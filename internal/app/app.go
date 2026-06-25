// Package app wires together config, cert, dnscore, and doh into a runnable
// DoH server, and exposes testable seams for constructing and driving the
// server lifecycle.
//
// The split between Build and Run is deliberate: Build is a pure function over
// a *config.Config that returns a fully-configured *http.Server (with TLSConfig
// populated from an in-memory certificate), suitable for table-driven tests.
// Run is the process-level entry point that owns the listener, signal handling,
// graceful shutdown, and logging — the parts that touch the OS and are awkward
// to unit-test directly.
package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"decert-doh/internal/cert"
	"decert-doh/internal/config"
	"decert-doh/internal/dnscore"
	"decert-doh/internal/doh"
)

// ShutdownTimeout bounds how long Run waits for in-flight requests to finish
// during a graceful shutdown. It is intentionally short so a stuck handler
// cannot hang the process indefinitely; Go's http.Server.Shutdown closes keep-
// alive idle connections immediately and waits for active ones only.
const ShutdownTimeout = 10 * time.Second

// Build assembles a fully-configured *http.Server from cfg without touching the
// network. It loads the TLS certificate in memory, builds the DNS resolver, and
// constructs the DoH http.Handler. The returned server's TLSConfig is populated
// with the in-memory certificate (so callers MUST serve it with ServeTLS using
// empty cert/key paths, never via ListenAndServeTLS with file paths).
//
// The server's Handler is the multi-profile doh handler (one resolver per
// profile): the default profile is served at /dns-query and each named profile
// at /<name>/dns-query. With no named profiles (cfg.Profiles empty) this is
// indistinguishable from the single-profile /dns-query behavior. ReadHeaderTimeout
// is set to mitigate slowloris; WriteTimeout is intentionally left zero so that
// slow upstream DNS responses are not aborted mid-write (a fixed WriteTimeout
// would break large or legitimately slow answers).
func Build(cfg *config.Config) (*http.Server, error) {
	if cfg == nil {
		return nil, errors.New("app: nil config")
	}

	// Load certificate entirely in memory; nothing decrypted touches disk.
	tlsCert, err := cert.LoadTLS(cfg)
	if err != nil {
		return nil, fmt.Errorf("app: load tls: %w", err)
	}

	// Build one resolver per profile. The default profile's content lives at
	// the top level of cfg (cfg.DefaultProfile() assembles it); each named
	// profile lives under cfg.Profiles and is served at /<name>/dns-query. A
	// zero UpstreamTimeout selects dnscore.DefaultTimeout (2s) inside New, so
	// the default profile's resolution (cfg.UpstreamTimeout) keeps its today's
	// behavior when that field is unset.
	defaultResolver, err := dnscore.FromProfile(cfg.DefaultProfile())
	if err != nil {
		return nil, fmt.Errorf("app: build resolver for default profile: %w", err)
	}
	runtimes := map[string]doh.ProfileRuntime{
		"default": {Resolver: defaultResolver, DebugEnabled: cfg.Debug},
	}
	for name, p := range cfg.Profiles {
		r, err := dnscore.FromProfile(p)
		if err != nil {
			return nil, fmt.Errorf("app: build resolver for profile %q: %w", name, err)
		}
		runtimes[name] = doh.ProfileRuntime{Resolver: r, DebugEnabled: p.Debug}
	}

	// Wire a per-request access log. The doh.Logger contract guarantees only
	// method, path, status, and a resolver error are forwarded — never request
	// or response bodies — so this cannot leak DNS query/answer contents. We
	// log to the standard logger (stderr); errors are surfaced directly while
	// successes are summarized so operators get visibility into 4xx/5xx rates.
	//
	// The doh.DebugLogger seam is always wired (not gated on cfg.Debug). Debug
	// is per-profile now: HandlerWithProfiles emits a DebugRecord only for
	// profiles whose ProfileRuntime.DebugEnabled is true. So a named profile
	// with debug: true produces debug logs even when the default profile has
	// debug off, and the default profile's flag is cfg.Debug (the top-level
	// switch). The DebugRecord still holds only scalars populated upstream by
	// the doh handler, so the access log's secret-free contract is preserved;
	// this merely adds a second, more verbose log line per resolved request on
	// the profiles that opted in.
	dbg := debugRequestLogger
	handler := doh.HandlerWithProfiles(runtimes, "default", requestLogger, dbg)

	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{*tlsCert},
		MinVersion:   tls.VersionTLS12,
		// Advertise both HTTP/2 (RFC 8484 wants h2) and HTTP/1.1 (fallback) on
		// the same port. The stdlib enables HTTP/2 automatically when the
		// *tls.Config of an *http.Server lists "h2" in NextProtos, so an
		// explicit http2.ConfigureServer call is not required.
		NextProtos: []string{"h2", "http/1.1"},
	}

	srv := &http.Server{
		Addr:              cfg.ListenAddr(),
		Handler:           handler,
		TLSConfig:         tlsConf,
		ReadHeaderTimeout: 10 * time.Second, // slowloris guard
		// ReadTimeout/WriteTimeout left at zero: DNS queries are tiny, but the
		// upstream leg can legitimately take up to the resolver timeout. A
		// fixed WriteTimeout would cancel large/slow writes mid-response.
		// IdleTimeout caps keep-alive idle connections; zero means stdlib
		// default (ReadTimeout, but that's also zero), so set it explicitly.
		IdleTimeout: 120 * time.Second,
	}

	return srv, nil
}

// profileNames returns the list of profile names for the startup log line:
// "default" first, then the named profiles in sorted order. Sorting keeps the
// line stable across Go map-iteration runs and matches the order operators
// expect (default is always the bare /dns-query endpoint). Returns nil for a
// nil cfg (Run never passes one, but the guard keeps the helper safe).
func profileNames(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	names := make([]string, 0, 1+len(cfg.Profiles))
	names = append(names, "default")
	named := make([]string, 0, len(cfg.Profiles))
	for n := range cfg.Profiles {
		named = append(named, n)
	}
	sort.Strings(named)
	return append(names, named...)
}

// requestLogger is the doh.Logger adapter that forwards a one-line summary of
// each completed request to the standard logger (stderr). It never receives
// request/response bodies (enforced by the doh.Logger signature), so it cannot
// leak DNS query or answer contents. Only non-2xx responses and errors are
// logged at the standard level to keep the log volume low on a busy server;
// this is an access log, not a debug trace.
func requestLogger(method, path string, status int, err error) {
	if status >= 200 && status < 300 && err == nil {
		// Quiet success: do not spam on a busy resolver. (Uncomment to log all.)
		return
	}
	if err != nil {
		log.Printf("doh %s %s -> %d: %v", method, path, status, err)
		return
	}
	log.Printf("doh %s %s -> %d", method, path, status)
}

// debugRequestLogger writes a one-line per-request debug record to the standard
// logger (stderr). It carries parsed query metadata (name/type) and the
// connection endpoints — exactly what an operator needs to trace a resolution.
// Like requestLogger it never touches raw bodies; the DebugRecord holds only
// scalars populated upstream by the doh handler.
func debugRequestLogger(r doh.DebugRecord) {
	if r.Err != nil {
		log.Printf("doh-debug: src=%s dst=%s name=%s type=%s -> %d: %v",
			r.SourceIP, r.DestIP, r.Name, r.Qtype, r.Status, r.Err)
		return
	}
	log.Printf("doh-debug: src=%s dst=%s name=%s type=%s -> %d",
		r.SourceIP, r.DestIP, r.Name, r.Qtype, r.Status)
}

// Run is the process entry point: it loads config from cfgPath, builds the
// server, serves HTTPS, and blocks until a shutdown signal arrives or the
// server fails fatally. It logs progress at each step and never logs secrets.
// It returns a process exit code; main should pass it straight to os.Exit.
func Run(cfgPath string) int {
	logger := log.New(os.Stderr, "decert-doh: ", log.LstdFlags|log.Lmsgprefix)

	cfg, err := config.Load(cfgPath)
	if err != nil {
		logger.Printf("load config: %v", err)
		return 1
	}
	logger.Printf("config loaded from %s", cfgPath)

	srv, err := Build(cfg)
	if err != nil {
		logger.Printf("build server: %v", err)
		return 1
	}
	// Build already loaded the cert; report the configured method only (no
	// secrets). For auto, surface the effective method via what was configured.
	logger.Printf("tls certificate loaded (method: %s)", cfg.TLS.Decrypt)

	// Resolver stats: Build constructed one resolver per profile internally;
	// re-derive the profile count and names from the config (cheap, accurate).
	// Default is always first; named profiles follow in sorted order so the log
	// line is stable across map-iteration runs.
	logger.Printf("dns resolver ready (%d profiles: %s)",
		1+len(cfg.Profiles), strings.Join(profileNames(cfg), ", "))

	// Surface debug logging state so operators notice it's on at startup.
	if cfg.Debug {
		logger.Printf("per-request debug logging enabled")
	}

	// Bind the TCP listener ourselves so bind errors surface before we claim
	// to be up, and so we control Close ordering on shutdown.
	listener, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		logger.Printf("listen %s: %v", srv.Addr, err)
		return 1
	}

	// Signal handling: SIGINT works everywhere (Ctrl+C). SIGTERM is the
	// standard kill signal on Unix; on Windows it exists but the OS does not
	// deliver it to console apps, so SIGINT is the reliable shutdown trigger
	// there. We register both; either triggers shutdown.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serveErr := make(chan error, 1)
	go func() {
		// ServeTLS with EMPTY cert/key paths: the certificate already lives in
		// srv.TLSConfig.Certificates, so we must not (and cannot) point at disk
		// files. Passing "" is the documented way to honor TLSConfig.Certificates.
		serveErr <- srv.ServeTLS(listener, "", "")
	}()

	logger.Printf("server listening on https://%s/dns-query", srv.Addr)

	// Wait for either a shutdown signal or a fatal serve error (e.g. bind
	// failure that slipped past net.Listen, or ServeTLS returning).
	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Printf("serve: %v", err)
			return 1
		}
		// ErrServerClosed means Shutdown was called elsewhere; treat as clean.
		return 0
	case <-ctx.Done():
		logger.Printf("shutting down")
	}

	// Bound the shutdown so a stuck handler cannot hang the process.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), ShutdownTimeout)
	defer cancel()

	// Shutdown closes the listener and waits for active requests; the listener
	// we opened above is now owned by srv (ServeTLS accepted it), so we do not
	// Close it ourselves here.
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Printf("shutdown: %v", err)
		return 1
	}
	return 0
}
