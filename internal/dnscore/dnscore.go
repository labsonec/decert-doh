// Package dnscore turns raw DNS wire-format queries into raw wire-format
// answers. It answers A/AAAA questions from a static hostname->IP table first,
// and falls back to proxying the query to configured upstream resolvers over
// UDP. It has no HTTP dependency and is fully unit-testable on its own.
//
// Resolution order for a single query:
//  1. Parse the wire-format query. A malformed query yields an error wrapping
//     ErrQueryMalformed (Phase 4 maps this to HTTP 400).
//  2. If the question is A or AAAA and the QNAME is owned by the static table,
//     synthesize an answer and return it. A name we own is never proxied: a
//     family mismatch (e.g. AAAA asked but only IPv4 configured) returns a
//     NODATA-style empty answer with RcodeSuccess.
//  3. Otherwise proxy to upstreams in configured order. On transport error,
//     timeout, or SERVFAIL, try the next upstream. If all upstreams fail the
//     returned error wraps ErrUpstream (Phase 4 maps this to HTTP 502).
package dnscore

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"decert-doh/internal/config"
)

// DefaultTTL is the TTL applied to statically-synthesized A/AAAA records.
const DefaultTTL = 60 * time.Second

// DefaultTimeout is the per-upstream-query timeout used when Options.Timeout
// is zero.
const DefaultTimeout = 2 * time.Second

// Sentinel errors. Callers may use errors.Is against these to map to HTTP
// status codes (Phase 4): ErrQueryMalformed -> 400, ErrUpstream -> 502.
var (
	// ErrQueryMalformed wraps errors caused by an unparseable DNS query.
	ErrQueryMalformed = errors.New("dnscore: malformed query")
	// ErrUpstream wraps errors indicating all upstreams failed.
	ErrUpstream = errors.New("dnscore: upstream failure")
	// ErrNoUpstream indicates the resolver has no upstreams to fall back to.
	// Returned directly (not wrapping ErrUpstream) when a non-static query
	// arrives and Options.Upstream was empty.
	ErrNoUpstream = errors.New("dnscore: no upstream configured")
)

// UpstreamProtocol selects the transport for a configured upstream. It mirrors
// config.Protocol without dragging the config package into dnscore's pure
// resolution layer.
type UpstreamProtocol string

const (
	// UpstreamUDP is plain DNS over UDP.
	UpstreamUDP UpstreamProtocol = "udp"
	// UpstreamDoH is DNS-over-HTTPS (RFC 8484). The DoH transport is built by
	// newDoHClient and wrapped by a dohUpstream at Resolver construction time.
	UpstreamDoH UpstreamProtocol = "doh"
)

// UpstreamSpec describes a single upstream resolver in a transport-agnostic
// form. Only the fields relevant to the selected Protocol are populated.
type UpstreamSpec struct {
	// Protocol is the transport selector (UpstreamUDP or UpstreamDoH).
	Protocol UpstreamProtocol
	// Address is the "host:port" of a UDP upstream.
	Address string
	// URL is the fully-qualified https URL of a DoH upstream (default path
	// already applied by the config layer).
	URL string
	// IP optionally pins the DoH upstream's host to literal IPs, skipping DNS
	// resolution of the URL host.
	IP []net.IP
	// Bootstrap is a list of "host:port" resolvers used to resolve the DoH
	// URL's host (mutually exclusive with IP).
	Bootstrap []string
}

// Options configures a Resolver.
type Options struct {
	// Static maps hostname -> IPs. Keys are DNS names; both exact and wildcard
	// ("*.suffix.") forms are accepted and matched case-insensitively. Names
	// may be FQDN (trailing dot) or not; they are canonicalized on construction.
	Static map[string][]net.IP

	// Upstream is the ordered list of upstream resolvers used as a fallback
	// for non-static queries. At least one entry is required.
	Upstream []UpstreamSpec

	// Timeout is the per-upstream-query timeout. If zero, DefaultTimeout is
	// used. The effective deadline is the minimum of this and any ctx deadline
	// passed to Resolve.
	Timeout time.Duration
}

// Resolver answers DNS queries: static-first, then upstream fallback.
// Construct one with New or FromConfig and reuse it across requests; it is
// safe for concurrent use.
type Resolver struct {
	opts Options

	// upstreams is the ordered list of built transports (one per Options.Upstream
	// spec), constructed once in New. Resolve iterates this slice directly.
	upstreams []upstream

	// static is keyed by the canonical (lowercased, FQDN) name for exact match.
	static map[string][]net.IP
	// wildcards holds canonical wildcard suffixes (without the leading "*.")
	// for wildcard matching, in insertion order is not required since we pick
	// the best (longest-suffix) match deterministically.
	wildcards []wildcardEntry
}

// upstream is the internal transport interface. Each implementation owns its
// connection state and is safe for concurrent use. proxyUpstream iterates the
// configured upstreams and calls exchange per spec.
type upstream interface {
	// exchange performs a single DNS exchange of q with this upstream,
	// returning the upstream's parsed reply. A nil reply with nil error is not
	// a valid result; implementations return an error in that case.
	exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error)
	// String returns a human-readable identifier for error messages (e.g. the
	// "host:port" of a UDP upstream, or the URL of a DoH upstream).
	String() string
}

// udpUpstream wraps a single UDP DNS server address with a pre-built
// dns.Client. It is the Phase-2 transport; Phase 3 adds dohUpstream.
type udpUpstream struct {
	addr   string
	client *dns.Client
}

func (u *udpUpstream) exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	resp, _, err := u.client.ExchangeContext(ctx, q, u.addr)
	return resp, err
}

func (u *udpUpstream) String() string { return u.addr }

// dohUpstream wraps a single DoH (RFC 8484) server URL with a pooled
// *http.Client built once at Resolver construction. Each exchange POSTs the
// wire-format query with Content-Type/Accept application/dns-message and
// unpacks the wire-format response.
type dohUpstream struct {
	url     string
	timeout time.Duration
	client  *http.Client
}

func (d *dohUpstream) exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	// Drive the per-call deadline through ctx so the rotation logic in
	// proxyUpstream sees a uniform transport-error/timeout path regardless of
	// protocol. Go's context takes the earlier of the parent deadline and this
	// timeout, so a shorter caller deadline wins automatically.
	if d.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.timeout)
		defer cancel()
	}

	wire, err := q.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack query: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh http status %d", resp.StatusCode)
	}

	// DNS messages are never large; cap the read so a malicious or buggy server
	// can't stream gigabytes at us.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}
	msg := new(dns.Msg)
	if err := msg.Unpack(body); err != nil {
		return nil, fmt.Errorf("unpack body: %w", err)
	}
	return msg, nil
}

func (d *dohUpstream) String() string { return d.url }

// newDoHClient builds the *http.Client for a DoH upstream. The transport
// selects one of three resolution modes at construction time (never per
// request), decided by the spec:
//   - spec.IP non-empty: pin to the listed IPs (round-robin across requests),
//     bypassing DNS resolution of the URL host entirely. TLS still verifies
//     against the URL host (SNI/cert hostname come from the request URL, not
//     the dial address).
//   - spec.Bootstrap non-empty: resolve the URL host via a *net.Resolver whose
//     Dial dials one of the bootstrap host:port entries (UDP/53) instead of the
//     system resolver.
//   - neither: the stdlib resolves the URL host via the OS resolver.
//
// The optional tlsCfg override is a package-internal seam used only by tests
// (to trust a test TLS server's self-signed cert or to disable verification
// for an in-process server pinned by IP). Production callers pass nil.
func newDoHClient(spec UpstreamSpec, tlsCfg *tls.Config) *http.Client {
	if tlsCfg == nil {
		tlsCfg = &tls.Config{}
	}
	transport := &http.Transport{
		ForceAttemptHTTP2:   true,
		TLSClientConfig:     tlsCfg,
		IdleConnTimeout:     30 * time.Second,
		MaxIdleConnsPerHost: 2,
		// Client.Timeout is left zero; per-call timeouts are driven via ctx so
		// rotation stays uniform across UDP/DoH upstreams.
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}

	switch {
	case len(spec.IP) > 0:
		// Host pin: ignore the dial host, round-robin the pinned IPs at the
		// requested port. TLS verification still uses the URL host.
		pin := &pinnedDialer{ips: make([]net.IP, len(spec.IP)), base: dialer}
		for i, ip := range spec.IP {
			pin.ips[i] = ip
		}
		transport.DialContext = pin.DialContext
	case len(spec.Bootstrap) > 0:
		// Bootstrap DNS: resolve the URL host via a *net.Resolver that dials the
		// configured bootstrap servers (UDP/53) instead of the system resolver.
		br := newBootstrapResolver(spec.Bootstrap)
		dialer.Resolver = br
		transport.DialContext = dialer.DialContext
	default:
		transport.DialContext = dialer.DialContext
	}

	return &http.Client{Transport: transport}
}

// pinnedDialer dials a fixed set of IPs in round-robin order, ignoring the
// host in the requested address and substituting the next pinned IP at the
// requested port. The TLS layer above us still validates against the URL host,
// so a pinned dial of e.g. 8.8.8.8:443 with a https://dns.google/... URL
// verifies the cert against dns.google.
type pinnedDialer struct {
	ips  []net.IP
	base *net.Dialer
	n    uint64
}

func (p *pinnedDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		// Fall back to a plain dial if we somehow can't split (shouldn't happen
		// for an http.Transport-issued call).
		return p.base.DialContext(ctx, network, addr)
	}
	idx := int(atomic.AddUint64(&p.n, 1)-1) % len(p.ips)
	target := net.JoinHostPort(p.ips[idx].String(), port)
	return p.base.DialContext(ctx, network, target)
}

// newBootstrapResolver returns a *net.Resolver whose Dial ignores the
// server address the stdlib passes and instead dials one of the configured
// bootstrap host:port entries (UDP/53) in round-robin order. The resolver is
// PreferGo so the custom Dial is actually consulted.
func newBootstrapResolver(bootstrap []string) *net.Resolver {
	servers := make([]string, len(bootstrap))
	copy(servers, bootstrap)
	var n uint64
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			idx := int(atomic.AddUint64(&n, 1)-1) % len(servers)
			d := &net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, "udp", servers[idx])
		},
	}
}

type wildcardEntry struct {
	// suffix is the canonical domain the wildcard governs, e.g. for
	// "*.svc.cluster.local." it is "svc.cluster.local.".
	suffix string
	ips    []net.IP
}

// New returns a Resolver configured by opts. It validates that at least one
// upstream is configured (and that each spec is well-formed for its protocol),
// builds the per-upstream transports into r.upstreams, and pre-indexes the
// static table into canonical exact and wildcard lookup structures.
func New(opts Options) (*Resolver, error) {
	if len(opts.Upstream) == 0 {
		return nil, errors.New("dnscore: Options.Upstream must not be empty")
	}
	upstreams := make([]upstream, 0, len(opts.Upstream))
	for i, spec := range opts.Upstream {
		switch spec.Protocol {
		case UpstreamUDP:
			if spec.Address == "" {
				return nil, fmt.Errorf("dnscore: upstream[%d] missing address", i)
			}
			if _, _, err := net.SplitHostPort(spec.Address); err != nil {
				return nil, fmt.Errorf("dnscore: upstream[%d] %q is not a valid host:port: %w", i, spec.Address, err)
			}
			upstreams = append(upstreams, &udpUpstream{
				addr: spec.Address,
				client: &dns.Client{
					Net: "udp",
					// Timeout is finalized below; capture by reference via a pointer
					// would complicate the API, so we set it per-udp-upstream after
					// the DefaultTimeout normalization.
					Timeout: opts.Timeout,
				},
			})
		case UpstreamDoH:
			if spec.URL == "" {
				return nil, fmt.Errorf("dnscore: upstream[%d] missing url", i)
			}
			upstreams = append(upstreams, &dohUpstream{
				url:     spec.URL,
				timeout: opts.Timeout,
				client:  newDoHClient(spec, nil),
			})
		default:
			return nil, fmt.Errorf("dnscore: upstream[%d]: unknown protocol %q", i, spec.Protocol)
		}
	}

	r := &Resolver{
		opts:      opts,
		upstreams: upstreams,
		static:    make(map[string][]net.IP, len(opts.Static)),
	}
	if r.opts.Timeout <= 0 {
		r.opts.Timeout = DefaultTimeout
	}
	// Re-stamp the per-upstream timeouts now that DefaultTimeout has been
	// normalized (a zero Options.Timeout becomes DefaultTimeout). UDP captures
	// it on its dns.Client; DoH stores it for the per-call ctx WithTimeout.
	for _, up := range r.upstreams {
		switch u := up.(type) {
		case *udpUpstream:
			u.client.Timeout = r.opts.Timeout
		case *dohUpstream:
			u.timeout = r.opts.Timeout
		}
	}
	for name, ips := range opts.Static {
		canon := dns.CanonicalName(name)
		if isWildcardPattern(name) {
			// Strip the leading "*." and store the governed suffix in canonical
			// form. CanonicalName already lowercased and FQDN'd it.
			suffix := strings.TrimPrefix(canon, "*.")
			r.wildcards = append(r.wildcards, wildcardEntry{suffix: suffix, ips: ips})
		} else {
			r.static[canon] = ips
		}
	}
	return r, nil
}

// FromConfig bridges a *config.Config into a Resolver. It builds the default
// profile from the top-level config fields and delegates to FromProfile. A
// timeout > 0 overrides the profile's UpstreamTimeout; a zero timeout falls
// through to cfg.DefaultProfile().UpstreamTimeout (which itself may be 0,
// selecting DefaultTimeout inside New). This preserves today's behavior where
// FromConfig(cfg, 0) selects DefaultTimeout and the app passes
// defaultResolverTimeout = 0.
func FromConfig(cfg *config.Config, timeout time.Duration) (*Resolver, error) {
	if cfg == nil {
		return nil, errors.New("dnscore: nil config")
	}
	p := cfg.DefaultProfile()
	if timeout > 0 {
		p.UpstreamTimeout = timeout
	}
	return FromProfile(p)
}

// FromProfile builds a Resolver from a single config profile (config-layer
// Profile, not the raw Config). It translates the profile's static entries and
// upstream list into dnscore Options, and uses p.UpstreamTimeout as the
// per-upstream-query timeout. A zero UpstreamTimeout selects DefaultTimeout
// (normalized inside New). Phase 4 builds one Resolver per profile via this
// function; FromConfig delegates here for the default profile.
func FromProfile(p config.Profile) (*Resolver, error) {
	static := make(map[string][]net.IP, len(p.Static))
	for name, ips := range p.Static {
		out := make([]net.IP, 0, len(ips))
		for _, sip := range ips {
			if sip.IP != nil {
				out = append(out, sip.IP)
			}
		}
		static[name] = out
	}
	specs := make([]UpstreamSpec, 0, len(p.Upstream))
	for _, u := range p.Upstream {
		spec := UpstreamSpec{
			Address:   u.Address,
			URL:       u.URL,
			Bootstrap: u.Bootstrap,
		}
		switch u.Protocol {
		case config.ProtocolUDP:
			spec.Protocol = UpstreamUDP
		case config.ProtocolDoH:
			spec.Protocol = UpstreamDoH
		}
		spec.IP = make([]net.IP, 0, len(u.IP))
		for _, ip := range u.IP {
			if ip.IP != nil {
				spec.IP = append(spec.IP, ip.IP)
			}
		}
		specs = append(specs, spec)
	}
	return New(Options{
		Static:   static,
		Upstream: specs,
		Timeout:  p.UpstreamTimeout,
	})
}

// Resolve answers a raw DNS wire-format query.
//
// Returns the raw wire-format answer, or an error wrapping ErrQueryMalformed
// (HTTP 400), ErrNoUpstream, or ErrUpstream (HTTP 502).
//
// Cancellation/deadline: the ctx deadline is honored for the upstream leg. If
// ctx is already expired when Resolve is called, ctx.Err() is returned.
func (r *Resolver) Resolve(ctx context.Context, rawQuery []byte) (rawAnswer []byte, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var q dns.Msg
	if err := q.Unpack(rawQuery); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrQueryMalformed, err)
	}

	// Static resolution is purely in-memory and cannot be cancelled.
	if raw, ok := r.tryStatic(&q); ok {
		return raw, nil
	}

	// No static answer: proxy upstream.
	if len(r.upstreams) == 0 {
		// Should not happen for a Resolver built via New (which rejects empty
		// upstreams), but guard anyway in case the zero-value slips through.
		return nil, ErrNoUpstream
	}
	return r.proxyUpstream(ctx, &q)
}

// tryStatic attempts to answer q from the static table. It returns
// (answerBytes, true) on a static hit (including NODATA), and (nil, false) if
// the query is not eligible for static synthesis or the name is not owned.
func (r *Resolver) tryStatic(q *dns.Msg) ([]byte, bool) {
	// Only single-question A/AAAA queries are eligible for static synthesis.
	// Anything else (zero questions, multi-question, other qtypes) falls
	// through to upstream.
	if len(q.Question) != 1 {
		return nil, false
	}
	question := q.Question[0]
	if question.Qclass != dns.ClassINET {
		return nil, false
	}
	switch question.Qtype {
	case dns.TypeA, dns.TypeAAAA:
	default:
		return nil, false
	}

	ips := r.lookupStatic(question.Name)
	if ips == nil {
		// Not a name we own; let upstream handle it.
		return nil, false
	}

	resp := r.synthesize(q, question, ips)
	packed, err := resp.Pack()
	if err != nil {
		// Synthesis builds a structurally simple message; packing should not
		// fail. If it ever does, surface as a generic error rather than crash.
		return nil, false
	}
	return packed, true
}

// lookupStatic finds the configured IPs for name, consulting exact matches
// first and then wildcard suffixes. Returns nil if name is not owned.
func (r *Resolver) lookupStatic(name string) []net.IP {
	canon := dns.CanonicalName(name)
	if ips, ok := r.static[canon]; ok {
		return ips
	}
	// Wildcard: a wildcard "*.X." matches "<one or more labels>.X.".
	// Names exactly equal to the suffix (no leading label) do NOT match the
	// wildcard per RFC 4592; they must be present as a literal entry.
	if strings.HasPrefix(canon, "*.") {
		// A query whose QNAME is itself a wildcard is unusual; don't match.
		return nil
	}
	for _, wc := range r.wildcards {
		// Match on label boundaries by anchoring with a leading dot, so that
		// e.g. "asvc.cluster.local." does NOT match "*.svc.cluster.local.".
		fullSuffix := "." + wc.suffix
		if !strings.HasSuffix(canon, fullSuffix) {
			continue
		}
		// There must be at least one prepended label (RFC 4592: the wildcard
		// matches <anything>.X with one or more labels).
		if prefix := strings.TrimSuffix(canon, fullSuffix); prefix == "" {
			continue
		}
		return wc.ips
	}
	return nil
}

// synthesize builds a static NOERROR response for question. If none of ips
// match the requested family (A wants IPv4, AAAA wants IPv6), the response is
// an empty-answer NODATA reply (still NOERROR) — we own the name so we never
// forward to upstream.
func (r *Resolver) synthesize(q *dns.Msg, question dns.Question, ips []net.IP) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(q)
	resp.RecursionAvailable = true
	resp.Authoritative = true
	resp.Rcode = dns.RcodeSuccess

	ttl := uint32(DefaultTTL / time.Second)
	want4 := question.Qtype == dns.TypeA
	for _, ip := range ips {
		ip4 := ip.To4()
		var rr dns.RR
		switch {
		case want4 && ip4 != nil:
			rr = &dns.A{Hdr: dnsRRHeader(question.Name, dns.TypeA, ttl), A: ip4}
		case !want4 && ip4 == nil && ip.To16() != nil:
			rr = &dns.AAAA{Hdr: dnsRRHeader(question.Name, dns.TypeAAAA, ttl), AAAA: ip.To16()}
		default:
			// Wrong family for this qtype; skip.
			continue
		}
		resp.Answer = append(resp.Answer, rr)
	}
	// If no IPs matched the family, resp.Answer is empty -> NODATA NOERROR.
	return resp
}

func dnsRRHeader(name string, rtype uint16, ttl uint32) dns.RR_Header {
	return dns.RR_Header{
		Name:   name,
		Rrtype: rtype,
		Class:  dns.ClassINET,
		Ttl:    ttl,
	}
}

// proxyUpstream forwards q to each configured upstream in order, returning the
// first successful answer. A response with RcodeServerFailure counts as a
// failure (try the next upstream). Transport errors and timeouts also rotate.
// The ctx deadline is enforced by each transport's exchange (UDP's dns.Client
// honors both its own Timeout and the ctx deadline; whichever expires first
// wins). All per-iteration behavior (q.Copy + RD=1 forcing, SERVFAIL→rotate,
// transport-error/timeout→rotate, ctx.Err() short-circuit, RA=1 advertisement,
// sanitizeAnswer, and Pack) is preserved verbatim from the pre-abstraction
// single-client loop.
func (r *Resolver) proxyUpstream(ctx context.Context, q *dns.Msg) ([]byte, error) {
	var lastErr error
	for _, up := range r.upstreams {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// Always request recursion. We advertise RA=1 on our response (we are
		// a recursive resolver for the client, RFC 8484 §4.1), so we must
		// actually ask the upstream to recurse by setting RD=1 — regardless of
		// what RD bit the client sent. Forwarding a client's RD=0 verbatim
		// would make a recursive upstream return a referral (no terminal
		// records) instead of resolving. q.Copy() is the per-iteration working
		// copy; mutating it leaves the caller's q untouched.
		forward := q.Copy()
		forward.RecursionDesired = true
		resp, err := up.exchange(ctx, forward)
		if err != nil {
			lastErr = fmt.Errorf("dnscore: upstream %s: %w", up.String(), err)
			// i/o error, timeout, or ctx cancelled -> rotate (unless ctx is
			// done, in which case we short-circuit below).
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		if resp == nil {
			lastErr = fmt.Errorf("dnscore: upstream %s: empty response", up.String())
			continue
		}
		if resp.Rcode == dns.RcodeServerFailure {
			lastErr = fmt.Errorf("dnscore: upstream %s: SERVFAIL", up.String())
			continue
		}
		// Advertise recursion available: a DoH server acts as a recursive
		// resolver for its clients (RFC 8484 §4.1), so we set RA=1 and RD=1
		// (done on the forward above) ourselves rather than relaying whatever
		// bits the upstream returned — many upstreams answer UDP/53 with RA=0
		// even on a full recursive answer. This is accurate: we genuinely do
		// recurse on the client's behalf.
		resp.RecursionAvailable = true
		// Sanitize the answer section. Some recursive upstreams (e.g.
		// 223.5.5.5) return a "bloated" answer that crams the CNAME chain and
		// terminal records into the Answer section together with unrelated
		// NS-glue records and even records of a type that does not match the
		// query (e.g. an AAAA RR mixed into the answer to an A query). Strict
		// DoH clients (curl's --doh-url) walk the answer section per-RR and
		// reject the entire response as soon as they hit a record whose type is
		// neither the queried type nor CNAME/DNAME, surfacing "DoH: Unexpected
		// TYPE" -> "Could not resolve host". Trim those records so clients
		// always receive a clean answer.
		sanitizeAnswer(resp)
		// Success: return the packed wire bytes of the upstream response.
		packed, err := resp.Pack()
		if err != nil {
			lastErr = fmt.Errorf("dnscore: upstream %s: pack response: %w", up.String(), err)
			continue
		}
		return packed, nil
	}
	if lastErr == nil {
		lastErr = errors.New("dnscore: no upstream attempted")
	}
	return nil, fmt.Errorf("%w: %v", ErrUpstream, lastErr)
}

// sanitizeAnswer trims records from resp's Answer section that a strict DoH
// client cannot consume, leaving only the records that actually answer the
// question: the CNAME/DNAME chain rooted at the question name, plus records of
// the requested type that sit on that chain. It is applied to upstream-proxied
// responses because some recursive resolvers return a "bloated" answer (the
// CNAME chain and terminal records together with unrelated NS-glue and even
// mismatched-type RRs, all crammed into the Answer section) that makes clients
// like curl's --doh-url reject the whole response ("DoH: Unexpected TYPE") or
// hand out bogus IPs.
//
// Rules:
//   - With a single INET question, walk the CNAME/DNAME chain starting at the
//     question name. Keep a record iff its owner name is on the chain AND its
//     type is the question type, CNAME, or DNAME. Everything else (NS-glue
//     A's, a stray AAAA in an A answer, records for unrelated names) is
//     dropped.
//   - With zero or multiple questions we cannot infer the expected name/type,
//     so the Answer section is left untouched (relayed as-is). Multi-question
//     queries are unusual over DoH and the upstream's answer is the best we
//     have; correctness there is the upstream's responsibility.
//
// The Authority and Additional sections are untouched. This only narrows the
// Answer section; it never fabricates records.
func sanitizeAnswer(resp *dns.Msg) {
	if len(resp.Question) != 1 {
		return
	}
	q := resp.Question[0]
	if q.Qclass != dns.ClassINET {
		return
	}
	// Build the set of owner names reachable from the question name by
	// following CNAME/DNAME targets in the Answer section. A loop or absurdly
	// long chain is bounded to keep a malicious upstream from pinning us.
	const maxChain = 16
	chain := make(map[string]struct{}, maxChain+1)
	cur := dns.CanonicalName(q.Name)
	chain[cur] = struct{}{}
	for i := 0; i < maxChain; i++ {
		var next string
		for _, rr := range resp.Answer {
			h := rr.Header()
			if !strings.EqualFold(h.Name, cur) {
				continue
			}
			switch h.Rrtype {
			case dns.TypeCNAME:
				if c, ok := rr.(*dns.CNAME); ok {
					next = dns.CanonicalName(c.Target)
				}
			case dns.TypeDNAME:
				// DNAME synth is complex; accept any DNAME whose owner is on the
				// chain (owner-name match already gates it) without rewriting.
				next = "" // DNAME does not rename `cur` itself; stop following.
			}
			if next != "" {
				break
			}
		}
		if next == "" || next == cur {
			break
		}
		cur = next
		chain[cur] = struct{}{}
	}

	keep := make([]dns.RR, 0, len(resp.Answer))
	for _, rr := range resp.Answer {
		h := rr.Header()
		if _, onChain := chain[dns.CanonicalName(h.Name)]; !onChain {
			continue
		}
		switch h.Rrtype {
		case dns.TypeCNAME, dns.TypeDNAME, q.Qtype:
			keep = append(keep, rr)
		}
	}
	resp.Answer = keep
}

// isWildcardPattern reports whether name is a DNS wildcard pattern: a leading
// "*." label followed by a non-empty suffix domain. "*.local." and
// "*.svc.cluster.local." both qualify; "*." alone does not.
func isWildcardPattern(name string) bool {
	canon := strings.ToLower(name)
	if !strings.HasPrefix(canon, "*.") {
		return false
	}
	rest := strings.TrimPrefix(canon, "*.")
	rest = strings.TrimSuffix(rest, ".")
	return rest != ""
}
