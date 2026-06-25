// Package doh implements the DNS-over-HTTPS (RFC 8484) HTTP handler for decert-doh.
//
// It exposes an http.Handler that accepts DNS wire-format queries over HTTP at
// the /dns-query path and delegates them to a *dnscore.Resolver. This package
// is transport-agnostic: it does not configure TLS, HTTP/2, or the listener —
// that is the caller's (Phase 5) responsibility. The handler is a plain
// http.Handler suitable for use with http.ListenAndServeTLS once TLS is set up.
//
// Supported per RFC 8484:
//   - POST /dns-query with Content-Type: application/dns-message, body = raw
//     DNS query. Returns 200 + application/dns-message.
//   - GET /dns-query?dns=<base64url(raw query)>. Returns 200 +
//     application/dns-message.
//
// Status mapping from resolver errors:
//   - dnscore.ErrQueryMalformed -> 400 Bad Request
//   - dnscore.ErrUpstream / dnscore.ErrNoUpstream -> 502 Bad Gateway
//   - context cancellation/deadline -> 502 Bad Gateway (best effort)
//   - any other error -> 500 Internal Server Error
package doh

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	"decert-doh/internal/dnscore"
)

// DNSMediaType is the media type for DNS wire-format messages per RFC 8484.
const DNSMediaType = "application/dns-message"

// QueryPath is the single DoH endpoint path (RFC 8484). It is matched
// case-sensitively.
const QueryPath = "/dns-query"

// maxBodyBytes caps the size of a POSTed DNS query. RFC 8484 queries are small
// (a typical A query is ~30 bytes); EDNS0-upgraded queries stay well under 1KB.
// 8KB is a generous ceiling that still rejects accidental large uploads. GET
// queries are bounded separately by the base64 decode of the ?dns parameter.
const maxBodyBytes = 8 * 1024

// Logger is the logging seam. It receives a structured summary of each
// completed request: the HTTP method, the path, the response status, and any
// error returned by the resolver (nil on success). Implementations must not
// panic; the default no-op Logger discards everything. The handler never
// passes request or response bodies to the Logger, so secret-free logging is
// guaranteed at this layer.
type Logger func(method, path string, status int, err error)

// noopLogger discards all log entries. It is the zero-value behavior.
func noopLogger(method, path string, status int, err error) {}

// DebugRecord is the per-request debug record forwarded to a DebugLogger.
type DebugRecord struct {
	Method   string // HTTP method (GET/POST)
	SourceIP string // client IP (X-Forwarded-For[0] if present, else RemoteAddr host)
	DestIP   string // server local IP the connection arrived on ("-" if unavailable)
	Name     string // first question name (root dot trimmed; "-" if unparseable)
	Qtype    string // requested record type string ("A"; "-" if unparseable)
	Status   int    // HTTP status written
	Err      error  // resolver error, nil on success
	Profile  string // profile name that served the request ("default" for the bare /dns-query path)
}

// DebugLogger receives a DebugRecord for each request that reaches resolution.
// Called only when debug logging is enabled (HandlerWithLoggerAndDebug with a
// non-nil dbg). Unlike Logger it carries parsed query metadata (name/type),
// not raw bodies.
type DebugLogger func(r DebugRecord)

// handler serves DoH requests against a single *dnscore.Resolver. It is safe
// for concurrent use. Construct one with Handler or NewMux. profileName is the
// name recorded in DebugRecord for every request this handler serves ("default"
// unless a future caller overrides it); it is purely informational.
type handler struct {
	resolver    *dnscore.Resolver
	profileName string
	log         Logger
	dbg         DebugLogger // nil = debug logging off
}

// Handler returns an http.Handler that serves DoH (RFC 8484) at QueryPath
// using r. Requests to any other path fall through to a 404. The returned
// handler is ready to hand to http.ListenAndServeTLS; setting up the TLS
// config and enabling HTTP/2 is the caller's job (Phase 5). Per-request
// logging is disabled (noopLogger); use HandlerWithLogger to enable it.
//
// Handler panics if r is nil, since a DoH handler without a resolver cannot
// serve any useful response.
func Handler(r *dnscore.Resolver) http.Handler {
	return newHandler(r, nil, nil)
}

// HandlerWithLogger is like Handler but forwards a structured summary of each
// completed request to log. log may be nil to disable per-request logging.
// The Logger receives only method, path, status, and the resolver error (if
// any); request and response bodies are never passed in, so secret-free
// logging is guaranteed at this layer.
func HandlerWithLogger(r *dnscore.Resolver, log Logger) http.Handler {
	return newHandler(r, log, nil)
}

// HandlerWithLoggerAndDebug is like HandlerWithLogger but also forwards a
// DebugRecord per resolved request to dbg when dbg != nil. Pass nil dbg to
// keep debug logging off. The access log (log) and the debug log (dbg) are
// independent seams: both fire (in that order) for requests that reach
// resolveAndWrite.
func HandlerWithLoggerAndDebug(r *dnscore.Resolver, log Logger, dbg DebugLogger) http.Handler {
	return newHandler(r, log, dbg)
}

// NewMux returns a *http.ServeMux with the DoH handler mounted at QueryPath.
// Any unmapped path (anything other than /dns-query) yields the mux's standard
// 404. Use this if you want a self-contained mux to pass directly to an
// http.Server. For composition into an existing mux, call Handler and mount it
// yourself.
func NewMux(r *dnscore.Resolver) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle(QueryPath, Handler(r))
	return mux
}

// ProfileRuntime binds a resolver to its per-profile debug flag. The default
// profile and each named profile produce one of these at Build time. The
// DebugEnabled flag is the per-profile gate for the debug seam: only profiles
// whose flag is true emit a DebugRecord, independent of whether the shared dbg
// closure itself is non-nil.
//
// The type is exported because the cross-package caller (internal/app.Build)
// must name it in a map type literal (map[string]ProfileRuntime) when handing
// the per-profile resolvers to HandlerWithProfiles. The struct's fields are
// therefore exported as well; both are populated at construction time and
// treated as read-only by the handler.
type ProfileRuntime struct {
	Resolver     *dnscore.Resolver
	DebugEnabled bool
}

// HandlerWithProfiles returns an http.Handler that routes DoH requests to one
// of several named profiles selected by URL path:
//   - /dns-query          -> the default profile (runtimes[defaultKey])
//   - /<profile>/dns-query -> the named profile (runtimes[<profile>])
//
// Unknown profile names and any other path yield 404. profile names are never
// validated here — bad names cannot enter runtimes (the config layer rejects
// them at load), so map membership is the only gate.
//
// log and dbg are the same per-request seams as the single-profile handler: log
// receives (method, path, status, err); dbg receives a DebugRecord per resolved
// request but ONLY for profiles whose DebugEnabled is true. Pass nil log to
// disable access logging; pass nil dbg to disable debug logging entirely.
//
// Panics if runtimes is nil/empty, if defaultKey is absent from runtimes, or if
// any ProfileRuntime.Resolver is nil.
func HandlerWithProfiles(runtimes map[string]ProfileRuntime, defaultKey string, log Logger, dbg DebugLogger) http.Handler {
	if len(runtimes) == 0 {
		panic("doh: HandlerWithProfiles requires at least one profile runtime")
	}
	if _, ok := runtimes[defaultKey]; !ok {
		panic("doh: HandlerWithProfiles defaultKey not present in runtimes: " + defaultKey)
	}
	// Copy defensively so later mutation by the caller cannot change routing.
	cp := make(map[string]ProfileRuntime, len(runtimes))
	for name, rt := range runtimes {
		if rt.Resolver == nil {
			panic("doh: HandlerWithProfiles profile " + name + " has nil resolver")
		}
		cp[name] = rt
	}
	if log == nil {
		log = noopLogger
	}
	return &multiHandler{runtimes: cp, defaultKey: defaultKey, log: log, dbg: dbg}
}

// multiHandler is the multi-profile DoH handler. It holds one ProfileRuntime
// per profile name (always including defaultKey) and routes each request by URL
// path. log is always non-nil (noopLogger substituted at construction); dbg may
// be nil, in which case no debug records are produced regardless of any
// ProfileRuntime.DebugEnabled flag.
type multiHandler struct {
	runtimes   map[string]ProfileRuntime
	defaultKey string
	log        Logger
	dbg        DebugLogger
}

// ServeHTTP implements http.Handler. It parses the URL path into a profile
// name, looks up the matching ProfileRuntime, and delegates the request to the
// shared servePOST/serveGET helpers. Unknown profile names and unrecognized
// path shapes yield 404.
func (h *multiHandler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	profile, isDefault, ok := profileFromPath(req.URL.Path)
	if !ok {
		newRequestDeps(h.runtimes[h.defaultKey].Resolver, h.defaultKey, h.log, h.dbg, false).
			respondError(w, req, http.StatusNotFound, nil)
		return
	}

	var rt ProfileRuntime
	var profileName string
	if isDefault {
		// The default key always exists (the constructor checked it), but guard
		// anyway so a future caller cannot panic by mutating the map after the
		// constructor copied it defensively. A missing default here is a 500.
		rt, ok = h.runtimes[h.defaultKey]
		if !ok {
			newRequestDeps(nil, h.defaultKey, h.log, h.dbg, false).
				respondError(w, req, http.StatusInternalServerError, nil)
			return
		}
		profileName = h.defaultKey
	} else {
		rt, ok = h.runtimes[profile]
		if !ok {
			// Unknown profile name — 404, not 500: the path is well-formed but
			// names nothing we serve. Served under the requested profile name
			// so the access log records what was asked for.
			newRequestDeps(nil, profile, h.log, h.dbg, false).
				respondError(w, req, http.StatusNotFound, nil)
			return
		}
		profileName = profile
	}

	// debug records fire only when the shared dbg closure is non-nil AND the
	// selected profile's flag is on. This is the per-profile gate.
	debugOn := rt.DebugEnabled && h.dbg != nil
	d := newRequestDeps(rt.Resolver, profileName, h.log, h.dbg, debugOn)
	switch req.Method {
	case http.MethodPost:
		d.servePOST(w, req)
	case http.MethodGet:
		d.serveGET(w, req)
	default:
		// RFC 8484 only defines GET and POST. Advertise both via Allow.
		w.Header().Set("Allow", "GET, POST")
		d.respondError(w, req, http.StatusMethodNotAllowed, nil)
	}
}

// profileFromPath splits a DoH URL path into a profile name. It returns:
//   - ("", true, true)  for the bare /dns-query path (the default profile).
//   - (X, false, true)  for /X/dns-query where X is a single non-empty segment
//     with no further '/'. X itself is never inspected here; bad names cannot
//     reach the runtimes map (the config layer rejects them at load), so map
//     membership is the only gate.
//   - ("", false, false) for anything else (e.g. /dns-query/extra, //dns-query,
//     /a/b/dns-query, /foo, /dns-query/dns-query).
//
// The check is suffix-based and segment-counting: no regex is needed because
// the config layer already validated every profile name that can appear in a
// path.
func profileFromPath(path string) (profile string, isDefault bool, ok bool) {
	if path == QueryPath {
		return "", true, true
	}
	if !strings.HasSuffix(path, "/"+QueryPath[1:]) {
		// Not /dns-query and not a /.../dns-query shape.
		return "", false, false
	}
	// Strip the trailing "/dns-query" (including the leading '/') to leave the
	// /<profile> prefix. Require that prefix to be a single non-empty segment.
	prefix := strings.TrimSuffix(path, "/"+QueryPath[1:])
	if len(prefix) < 2 || prefix[0] != '/' {
		return "", false, false
	}
	rest := prefix[1:]
	if rest == "" || strings.Contains(rest, "/") {
		return "", false, false
	}
	return rest, false, true
}

// newHandler constructs a handler, substituting a no-op Logger when log is nil.
// dbg is stored as-is; a nil dbg keeps debug logging off. profileName defaults
// to "default" for the single-profile handler so its DebugRecords carry a
// profile like the multi-profile handler's do.
func newHandler(r *dnscore.Resolver, log Logger, dbg DebugLogger) *handler {
	if r == nil {
		panic("doh: nil resolver")
	}
	if log == nil {
		log = noopLogger
	}
	return &handler{resolver: r, profileName: "default", log: log, dbg: dbg}
}

// ServeHTTP implements http.Handler. It routes /dns-query to the DoH logic and
// rejects every other path with 404.
func (h *handler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	// RFC 8484 reserves a single well-known path. Match it exactly and
	// case-sensitively; anything else is not a DoH request.
	if req.URL.Path != QueryPath {
		// The single-profile handler has no notion of an unknown profile path;
		// the bare 404 uses the default profile name for log/debug continuity.
		newRequestDeps(h.resolver, h.profileName, h.log, h.dbg, h.dbg != nil).
			respondError(w, req, http.StatusNotFound, nil)
		return
	}

	d := newRequestDeps(h.resolver, h.profileName, h.log, h.dbg, h.dbg != nil)
	switch req.Method {
	case http.MethodPost:
		d.servePOST(w, req)
	case http.MethodGet:
		d.serveGET(w, req)
	default:
		// RFC 8484 only defines GET and POST. Advertise both via Allow.
		w.Header().Set("Allow", "GET, POST")
		d.respondError(w, req, http.StatusMethodNotAllowed, nil)
	}
}

// requestDeps bundles the per-request resolution dependencies shared by the
// single-profile handler and the multi-profile handler. Both assemble one of
// these after deciding which resolver/profile serves the request, then dispatch
// to the shared servePOST/serveGET/resolveAndWrite helpers. log is always
// non-nil (callers substitute noopLogger); dbg may be nil. debugOn gates the
// debug record: the single-profile handler sets it to (dbg != nil) for back-compat
// (its existing tests pass a non-nil dbg and expect records); the multi-profile
// handler sets it per-profile from profileRuntime.debugEnabled.
type requestDeps struct {
	resolver *dnscore.Resolver
	profile  string
	log      Logger
	dbg      DebugLogger
	debugOn  bool
}

// newRequestDeps is a small constructor that keeps the call sites readable. It
// does no defensive substitution of log (the handler/multiHandler constructors
// already substituted noopLogger once at build time).
func newRequestDeps(r *dnscore.Resolver, profile string, log Logger, dbg DebugLogger, debugOn bool) requestDeps {
	return requestDeps{resolver: r, profile: profile, log: log, dbg: dbg, debugOn: debugOn}
}

// servePOST handles POST /dns-query per RFC 8484 section 4.1.1.
func (d requestDeps) servePOST(w http.ResponseWriter, req *http.Request) {
	// Content-Type must be exactly application/dns-message (RFC 8484 requires
	// this media type). We accept an optional charset/etc. suffix by comparing
	// only the media type, but for v1 require the exact type; mismatches are
	// 415.
	ct := req.Header.Get("Content-Type")
	if !isDNSMediaType(ct) {
		d.respondError(w, req, http.StatusUnsupportedMediaType, nil)
		return
	}

	// If the client sent an Accept header, it must be willing to receive
	// application/dns-message. An empty/absent Accept means "anything goes"
	// and is accepted (lenient, per HTTP semantics).
	if !acceptsDNSMessage(req.Header.Get("Accept")) {
		d.respondError(w, req, http.StatusNotAcceptable, nil)
		return
	}

	// Cap the body to maxBodyBytes to avoid accidental large uploads; a DNS
	// query is never this big. Anything over the cap is a 413. We read into a
	// limited reader and detect the overflow explicitly so the 413 is always
	// written by us (not by the MaxBytesReader side-effect, which is unreliable
	// under httptest and when the body is fully buffered).
	body, ok := readCapped(req, maxBodyBytes)
	if !ok {
		d.respondError(w, req, http.StatusRequestEntityTooLarge, nil)
		return
	}

	d.resolveAndWrite(w, req, body)
}

// serveGET handles GET /dns-query?dns=<base64url> per RFC 8484 section 4.1.2.
func (d requestDeps) serveGET(w http.ResponseWriter, req *http.Request) {
	raw := req.URL.Query().Get("dns")
	if raw == "" {
		d.respondError(w, req, http.StatusBadRequest, nil)
		return
	}

	// RFC 8484 specifies base64url without padding. Be tolerant of padded
	// base64url too (some clients pad); try unpadded first, then padded.
	query, err := decodeDNSParam(raw)
	if err != nil {
		d.respondError(w, req, http.StatusBadRequest, nil)
		return
	}

	d.resolveAndWrite(w, req, query)
}

// resolveAndWrite runs the resolver and writes the canonical response. All
// resolver error categories are mapped to HTTP status here.
func (d requestDeps) resolveAndWrite(w http.ResponseWriter, req *http.Request, query []byte) {
	answer, err := d.resolver.Resolve(req.Context(), query)

	// status mirrors the HTTP status written below; it is also forwarded to
	// the debug logger (if enabled) exactly once after the switch.
	status := http.StatusOK
	switch {
	case err == nil:
		// Success: 200 + the raw answer. RFC 8484 requires the wire format as
		// the response body with the DNS media type.
		//
		// TODO(future): set Cache-Control from the minimum TTL in answer to
		// enable upstream/intermediate caching of eligible records. For v1 we
		// only set Content-Type.
		w.Header().Set("Content-Type", DNSMediaType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(answer)
		d.log(req.Method, req.URL.Path, http.StatusOK, nil)

	case errors.Is(err, dnscore.ErrQueryMalformed):
		status = http.StatusBadRequest
		d.respondError(w, req, http.StatusBadRequest, err)

	case errors.Is(err, dnscore.ErrUpstream), errors.Is(err, dnscore.ErrNoUpstream):
		status = http.StatusBadGateway
		d.respondError(w, req, http.StatusBadGateway, err)

	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		// The client went away or the request timed out. Best-effort 502; the
		// connection may already be torn down so the write can fail silently.
		status = http.StatusBadGateway
		d.respondError(w, req, http.StatusBadGateway, err)

	default:
		status = http.StatusInternalServerError
		d.respondError(w, req, http.StatusInternalServerError, err)
	}

	// Debug log: emit exactly one record per request reaching resolution. The
	// access log (d.log) above is unaffected; this seam carries parsed query
	// metadata. parseQueryMeta is best-effort and returns ("-","-") for an
	// unparseable query, which is the expected value in malformed-query paths.
	// debugOn (not dbg != nil) is the gate so the multi-profile handler can
	// suppress records per-profile even when the shared dbg closure is non-nil.
	if d.debugOn && d.dbg != nil {
		name, qtype := parseQueryMeta(query)
		d.dbg(DebugRecord{
			Method:   req.Method,
			SourceIP: clientIP(req),
			DestIP:   localIP(req),
			Name:     name,
			Qtype:    qtype,
			Status:   status,
			Err:      err,
			Profile:  d.profile,
		})
	}
}

// respondError writes status with a plain-text body and logs the request. err
// is forwarded to the Logger but never written into the response body (to keep
// error pages uniform and avoid leaking internals).
func (d requestDeps) respondError(w http.ResponseWriter, req *http.Request, status int, err error) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, http.StatusText(status)+"\n")
	d.log(req.Method, req.URL.Path, status, err)
}

// parseQueryMeta best-effort parses raw as a DNS message and returns the first
// question's name (trailing root dot removed) and qtype (as a human-readable
// string). On any parse error or when the message carries no questions, it
// returns ("-", "-"). It never panics.
func parseQueryMeta(raw []byte) (name, qtype string) {
	m := new(dns.Msg)
	if err := m.Unpack(raw); err != nil {
		return "-", "-"
	}
	if len(m.Question) == 0 {
		return "-", "-"
	}
	q := m.Question[0]
	name = strings.TrimSuffix(q.Name, ".")
	if name == "" {
		name = "." // root, post-trim
	}
	if s, ok := dns.TypeToString[q.Qtype]; ok {
		qtype = s
	} else {
		qtype = strconv.Itoa(int(q.Qtype))
	}
	return name, qtype
}

// clientIP returns the originating client IP for req. When an X-Forwarded-For
// header is present, the first comma-delimited entry (trimmed) is returned.
// Otherwise the host part of RemoteAddr is returned, falling back to the raw
// RemoteAddr if SplitHostPort fails.
func clientIP(req *http.Request) string {
	if xff := req.Header.Get("X-Forwarded-For"); xff != "" {
		if i := strings.IndexByte(xff, ','); i >= 0 {
			xff = xff[:i]
		}
		return strings.TrimSpace(xff)
	}
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		return req.RemoteAddr
	}
	return host
}

// localIP returns the server-side local IP the connection arrived on, read
// from the request's context (populated by net/http and httptest servers via
// http.LocalAddrContextKey). On any failure it returns "-".
func localIP(req *http.Request) string {
	v := req.Context().Value(http.LocalAddrContextKey)
	addr, ok := v.(net.Addr)
	if !ok || addr == nil {
		return "-"
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return "-"
	}
	return host
}

// readCapped reads req.Body, accepting at most limit bytes. A body of exactly
// limit bytes (or fewer) is returned in full. If the body has any bytes beyond
// limit, it returns (nil, false) so the caller can emit a 413. The limit+1
// slack read is what distinguishes "exactly at the cap" from "over the cap".
func readCapped(req *http.Request, limit int64) ([]byte, bool) {
	defer req.Body.Close()
	// Allow one byte over the cap so a body exactly at the limit is accepted
	// while anything larger is rejected after the first oversize read.
	r := io.LimitReader(req.Body, limit+1)
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, false
	}
	if int64(len(b)) > limit {
		return nil, false
	}
	return b, true
}

// isDNSMediaType reports whether ct is the DNS wire media type. It accepts the
// exact type, optionally followed by parameters (e.g. "; charset=..."), and is
// case-insensitive on the type/subtype. Trailing whitespace is tolerated.
func isDNSMediaType(ct string) bool {
	if ct == "" {
		return false
	}
	// Trim any parameters after the first ';'.
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.EqualFold(strings.TrimSpace(ct), DNSMediaType)
}

// acceptsDNSMessage reports whether the Accept header value allows
// application/dns-message to be returned. An empty accept means "*/*" and is
// accepted. Wildcards ("*/*", "application/*") are honored; specific other
// types only (without a matching wildcard or the DNS type) are rejected.
func acceptsDNSMessage(accept string) bool {
	accept = strings.TrimSpace(accept)
	if accept == "" {
		return true // absent = accept anything
	}
	for _, raw := range strings.Split(accept, ",") {
		entry := strings.TrimSpace(raw)
		// Drop parameters (e.g. ";q=0.9").
		if i := strings.IndexByte(entry, ';'); i >= 0 {
			entry = strings.TrimSpace(entry[:i])
		}
		if entry == "" {
			continue
		}
		if strings.EqualFold(entry, "*/*") ||
			strings.EqualFold(entry, "application/*") ||
			strings.EqualFold(entry, DNSMediaType) {
			return true
		}
	}
	return false
}

// decodeDNSParam decodes the base64url ?dns query parameter, accepting both
// padded (base64.URLEncoding) and unpadded (base64.RawURLEncoding) forms. RFC
// 8484 mandates unpadded base64url, but tolerating padding maximizes client
// compatibility at zero cost.
func decodeDNSParam(s string) ([]byte, error) {
	// Try unpadded first (the RFC form), then padded.
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

// Compile-time assertion that handler satisfies http.Handler.
var _ http.Handler = (*handler)(nil)
