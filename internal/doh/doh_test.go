package doh

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"decert-doh/internal/dnscore"
)

// --- test helpers --------------------------------------------------------

// newDNSServer starts an in-process UDP DNS server that answers A queries
// with a canned 192.0.2.53 record (the TEST-NET-1 documentation address). It
// returns the host:port address and registers t.Cleanup to shut it down.
//
// This mirrors the pattern in internal/dnscore/dnscore_test.go so end-to-end
// tests exercise a real upstream rather than a mock resolver.
func newDNSServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	addr := pc.LocalAddr().String()

	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.RecursionAvailable = true
		if len(req.Question) > 0 {
			q := req.Question[0]
			switch q.Qtype {
			case dns.TypeA:
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
					A:   net.ParseIP("192.0.2.53"),
				})
			case dns.TypeAAAA:
				resp.Answer = append(resp.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 30},
					AAAA: net.ParseIP("2001:db8::53"),
				})
			}
		}
		_ = w.WriteMsg(resp)
	})

	srv := &dns.Server{PacketConn: pc, Handler: mux, Net: "udp"}
	go func() { _ = srv.ActivateAndServe() }()

	t.Cleanup(func() {
		_ = srv.Shutdown()
		_ = pc.Close()
	})
	return addr
}

// newResolver builds a *dnscore.Resolver pointing at the given upstreams with a
// short timeout suitable for tests. Each upstream string is wrapped as a UDP
// UpstreamSpec, preserving the convenience of the variadic string signature for
// the transport-agnostic handler tests.
func newResolver(t *testing.T, upstreams ...string) *dnscore.Resolver {
	t.Helper()
	specs := make([]dnscore.UpstreamSpec, len(upstreams))
	for i, s := range upstreams {
		specs[i] = dnscore.UpstreamSpec{Protocol: dnscore.UpstreamUDP, Address: s}
	}
	r, err := dnscore.New(dnscore.Options{
		Upstream: specs,
		Timeout:  500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("dnscore.New: %v", err)
	}
	return r
}

// buildQuery packs a DNS query for (name, qtype) into wire format.
func buildQuery(t *testing.T, name string, qtype uint16) []byte {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	q.Id = 0x4242
	raw, err := q.Pack()
	if err != nil {
		t.Fatalf("pack query %s %d: %v", name, qtype, err)
	}
	return raw
}

// mustUnpack parses raw into a *dns.Msg, failing the test on error.
func mustUnpack(t *testing.T, raw []byte) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	if err := m.Unpack(raw); err != nil {
		t.Fatalf("unpack answer: %v", err)
	}
	return m
}

// newTestServer wires a handler backed by resolver into an httptest.Server and
// returns the server and a client. The server is shut down via t.Cleanup.
func newTestServer(t *testing.T, resolver *dnscore.Resolver) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(Handler(resolver))
	t.Cleanup(srv.Close)
	return srv
}

// doPOST issues a POST /dns-query with the given body and headers, returning
// the response (body unread).
func doPOST(t *testing.T, srv *httptest.Server, body []byte, contentType, accept string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+QueryPath, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	return resp
}

// doGET issues a GET /dns-query?dns=<encoded>, returning the response.
func doGET(t *testing.T, srv *httptest.Server, dnsParam string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+QueryPath+"?dns="+dnsParam, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	return resp
}

// readBody reads and closes resp.Body, failing the test on error.
func readBody(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return b
}

// assertStatus fails the test if resp.StatusCode != want.
func assertStatus(t *testing.T, resp *http.Response, want int) {
	t.Helper()
	if resp.StatusCode != want {
		t.Errorf("status = %d (%s), want %d (%s)", resp.StatusCode, resp.Status, want, http.StatusText(want))
	}
}

// assertHasA fails unless m carries an A RR matching wantIP.
func assertHasA(t *testing.T, m *dns.Msg, wantIP string) {
	t.Helper()
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok && a.A.String() == wantIP {
			return
		}
	}
	t.Errorf("answer missing A %s; got %d RRs: %v", wantIP, len(m.Answer), m.Answer)
}

// --- POST happy paths ----------------------------------------------------

func TestPOST_HappyPath(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	ts := newTestServer(t, resolver)

	query := buildQuery(t, "example.com.", dns.TypeA)
	resp := doPOST(t, ts, query, DNSMediaType, DNSMediaType)
	assertStatus(t, resp, http.StatusOK)
	if got := resp.Header.Get("Content-Type"); got != DNSMediaType {
		t.Errorf("Content-Type = %q, want %q", got, DNSMediaType)
	}

	m := mustUnpack(t, readBody(t, resp))
	if m.Id != 0x4242 {
		t.Errorf("Id = %#x, want 4242", m.Id)
	}
	if m.Rcode != dns.RcodeSuccess {
		t.Errorf("Rcode = %d, want success", m.Rcode)
	}
	assertHasA(t, m, "192.0.2.53")
}

// TestPOST_NoAcceptHeader verifies an absent Accept header is accepted
// (lenient: empty Accept means "accept anything").
func TestPOST_NoAcceptHeader(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	ts := newTestServer(t, resolver)

	query := buildQuery(t, "example.com.", dns.TypeA)
	resp := doPOST(t, ts, query, DNSMediaType, "")
	assertStatus(t, resp, http.StatusOK)
	if got := resp.Header.Get("Content-Type"); got != DNSMediaType {
		t.Errorf("Content-Type = %q, want %q", got, DNSMediaType)
	}
	m := mustUnpack(t, readBody(t, resp))
	assertHasA(t, m, "192.0.2.53")
}

// --- POST content negotiation errors -------------------------------------

func TestPOST_WrongContentType(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	ts := newTestServer(t, resolver)

	query := buildQuery(t, "example.com.", dns.TypeA)
	resp := doPOST(t, ts, query, "application/json", DNSMediaType)
	assertStatus(t, resp, http.StatusUnsupportedMediaType)
	_ = readBody(t, resp) // drain
}

func TestPOST_RefusingAccept(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	ts := newTestServer(t, resolver)

	query := buildQuery(t, "example.com.", dns.TypeA)
	resp := doPOST(t, ts, query, DNSMediaType, "text/html")
	assertStatus(t, resp, http.StatusNotAcceptable)
	_ = readBody(t, resp) // drain
}

// TestPOST_AcceptWildcard confirms Accept: */* and application/* both pass.
func TestPOST_AcceptWildcard(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	ts := newTestServer(t, resolver)

	query := buildQuery(t, "example.com.", dns.TypeA)
	for _, accept := range []string{"*/*", "application/*"} {
		resp := doPOST(t, ts, query, DNSMediaType, accept)
		assertStatus(t, resp, http.StatusOK)
		_ = readBody(t, resp)
	}
}

// --- POST oversized body -------------------------------------------------

func TestPOST_OversizedBody(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	ts := newTestServer(t, resolver)

	// Build a body strictly larger than maxBodyBytes.
	big := bytes.Repeat([]byte{0x41}, maxBodyBytes+1)
	resp := doPOST(t, ts, big, DNSMediaType, DNSMediaType)
	assertStatus(t, resp, http.StatusRequestEntityTooLarge)
	_ = readBody(t, resp)
}

// TestPOST_BodyExactlyAtCap is the boundary case: a body of exactly maxBodyBytes
// must be accepted (read, then rejected by the resolver as malformed, NOT 413).
func TestPOST_BodyExactlyAtCap(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	ts := newTestServer(t, resolver)

	at := bytes.Repeat([]byte{0x41}, maxBodyBytes)
	resp := doPOST(t, ts, at, DNSMediaType, DNSMediaType)
	// Not 413 — the read succeeded; the garbage bytes are a malformed query.
	if resp.StatusCode == http.StatusRequestEntityTooLarge {
		t.Errorf("status = 413 for body exactly at cap; should have been read")
	}
	assertStatus(t, resp, http.StatusBadRequest)
	_ = readBody(t, resp)
}

// --- GET happy paths -----------------------------------------------------

func TestGET_HappyPath_RawURLEncoding(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	ts := newTestServer(t, resolver)

	query := buildQuery(t, "example.com.", dns.TypeA)
	enc := base64.RawURLEncoding.EncodeToString(query)
	resp := doGET(t, ts, enc)
	assertStatus(t, resp, http.StatusOK)
	if got := resp.Header.Get("Content-Type"); got != DNSMediaType {
		t.Errorf("Content-Type = %q, want %q", got, DNSMediaType)
	}
	m := mustUnpack(t, readBody(t, resp))
	if m.Id != 0x4242 {
		t.Errorf("Id = %#x, want 4242", m.Id)
	}
	assertHasA(t, m, "192.0.2.53")
}

// TestGET_HappyPath_URLEncoding confirms padded base64url is also accepted.
func TestGET_HappyPath_URLEncoding(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	ts := newTestServer(t, resolver)

	query := buildQuery(t, "example.com.", dns.TypeA)
	enc := base64.URLEncoding.EncodeToString(query) // padded
	resp := doGET(t, ts, enc)
	assertStatus(t, resp, http.StatusOK)
	m := mustUnpack(t, readBody(t, resp))
	assertHasA(t, m, "192.0.2.53")
}

// --- GET errors ----------------------------------------------------------

func TestGET_MissingDNSParam(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	ts := newTestServer(t, resolver)

	req, err := http.NewRequest(http.MethodGet, ts.URL+QueryPath, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	assertStatus(t, resp, http.StatusBadRequest)
	_ = readBody(t, resp)
}

func TestGET_BadBase64(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	ts := newTestServer(t, resolver)

	// "@@@" is invalid in both RawURLEncoding and URLEncoding.
	resp := doGET(t, ts, "@@@")
	assertStatus(t, resp, http.StatusBadRequest)
	_ = readBody(t, resp)
}

// --- resolver error mapping ----------------------------------------------

// TestPOST_MalformedQuery confirms garbage bytes map to 400 (not 502): the
// resolver unpacks them, fails, and returns ErrQueryMalformed.
func TestPOST_MalformedQuery(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	ts := newTestServer(t, resolver)

	// Truncated junk that cannot be a DNS message but is well under the cap.
	resp := doPOST(t, ts, []byte{0x00, 0x01, 0xff}, DNSMediaType, DNSMediaType)
	assertStatus(t, resp, http.StatusBadRequest)
	_ = readBody(t, resp)
}

// TestGET_MalformedQuery covers the same path via GET.
func TestGET_MalformedQuery(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	ts := newTestServer(t, resolver)

	enc := base64.RawURLEncoding.EncodeToString([]byte{0x00, 0x01, 0xff})
	resp := doGET(t, ts, enc)
	assertStatus(t, resp, http.StatusBadRequest)
	_ = readBody(t, resp)
}

// TestUpstreamFailure_502 uses a resolver whose only upstream is a dead
// address (closed port on loopback) and confirms the handler maps it to 502.
func TestUpstreamFailure_502(t *testing.T) {
	// 127.0.0.1:1 is a privileged port that is almost always closed; the
	// short resolver timeout makes the failure quick.
	resolver := newResolver(t, "127.0.0.1:1")
	ts := newTestServer(t, resolver)

	query := buildQuery(t, "example.com.", dns.TypeA)
	resp := doPOST(t, ts, query, DNSMediaType, DNSMediaType)
	assertStatus(t, resp, http.StatusBadGateway)
	_ = readBody(t, resp)
}

// TestUpstreamFailure_502_GET covers the dead-upstream case via GET too.
func TestUpstreamFailure_502_GET(t *testing.T) {
	resolver := newResolver(t, "127.0.0.1:1")
	ts := newTestServer(t, resolver)

	enc := base64.RawURLEncoding.EncodeToString(buildQuery(t, "example.com.", dns.TypeA))
	resp := doGET(t, ts, enc)
	assertStatus(t, resp, http.StatusBadGateway)
	_ = readBody(t, resp)
}

// --- method / path handling ----------------------------------------------

func TestPUT_MethodNotAllowed(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	ts := newTestServer(t, resolver)

	req, err := http.NewRequest(http.MethodPut, ts.URL+QueryPath, bytes.NewReader(buildQuery(t, "x.", dns.TypeA)))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT: %v", err)
	}
	assertStatus(t, resp, http.StatusMethodNotAllowed)
	if got := resp.Header.Get("Allow"); got != "GET, POST" {
		t.Errorf("Allow = %q, want %q", got, "GET, POST")
	}
	_ = readBody(t, resp)
}

// TestDELETE_MethodNotAllowed checks a second non-allowed method for coverage.
func TestDELETE_MethodNotAllowed(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	ts := newTestServer(t, resolver)

	req, err := http.NewRequest(http.MethodDelete, ts.URL+QueryPath, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	assertStatus(t, resp, http.StatusMethodNotAllowed)
	if got := resp.Header.Get("Allow"); got != "GET, POST" {
		t.Errorf("Allow = %q, want %q", got, "GET, POST")
	}
	_ = readBody(t, resp)
}

func TestWrongPath_404(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	ts := newTestServer(t, resolver)

	resp, err := http.Get(ts.URL + "/foo")
	if err != nil {
		t.Fatalf("GET /foo: %v", err)
	}
	assertStatus(t, resp, http.StatusNotFound)
	_ = readBody(t, resp)
}

// TestWrongPath_POST confirms 404 is independent of method.
func TestWrongPath_404_POST(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	ts := newTestServer(t, resolver)

	query := buildQuery(t, "example.com.", dns.TypeA)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/elsewhere", bytes.NewReader(query))
	req.Header.Set("Content-Type", DNSMediaType)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /elsewhere: %v", err)
	}
	assertStatus(t, resp, http.StatusNotFound)
	_ = readBody(t, resp)
}

// --- NewMux --------------------------------------------------------------

// TestNewMux verifies the mux constructor mounts the handler at /dns-query and
// yields 404 for other paths (the mux's own NotFound).
func TestNewMux(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	ts := httptest.NewServer(NewMux(resolver))
	t.Cleanup(ts.Close)

	// /dns-query works.
	query := buildQuery(t, "example.com.", dns.TypeA)
	resp := doPOST(t, ts, query, DNSMediaType, DNSMediaType)
	assertStatus(t, resp, http.StatusOK)
	m := mustUnpack(t, readBody(t, resp))
	assertHasA(t, m, "192.0.2.53")

	// Other path -> 404 (from the mux).
	resp2, err := http.Get(ts.URL + "/nope")
	if err != nil {
		t.Fatalf("GET /nope: %v", err)
	}
	assertStatus(t, resp2, http.StatusNotFound)
	_ = readBody(t, resp2)
}

// --- Handler panics on nil ----------------------------------------------

func TestHandler_NilResolverPanics(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("Handler(nil) did not panic")
		}
	}()
	_ = Handler(nil)
}

// --- Logger seam ---------------------------------------------------------

// recordingLogger captures each log call for assertions in tests.
type recordingLogger struct {
	mu      sync.Mutex
	entries []logEntry
}

type logEntry struct {
	method string
	path   string
	status int
	err    error
}

func (l *recordingLogger) log(method, path string, status int, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, logEntry{method, path, status, err})
}

func (l *recordingLogger) last() (logEntry, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) == 0 {
		return logEntry{}, false
	}
	return l.entries[len(l.entries)-1], true
}

// TestLogger_ReceivesErrors wires a recording logger via the unexported
// constructor and confirms resolver errors are forwarded to it.
func TestLogger_ReceivesErrors(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)

	rec := &recordingLogger{}
	h := newHandler(resolver, rec.log, nil)
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	// Successful request -> logged with status 200 and nil err.
	resp := doPOST(t, ts, buildQuery(t, "example.com.", dns.TypeA), DNSMediaType, DNSMediaType)
	assertStatus(t, resp, http.StatusOK)
	_ = readBody(t, resp)
	if e, ok := rec.last(); !ok || e.status != http.StatusOK || e.err != nil {
		t.Errorf("after 200: last log = %+v ok=%v", e, ok)
	}

	// Malformed request -> logged with status 400 and a non-nil err.
	resp2 := doPOST(t, ts, []byte{0x00, 0x01}, DNSMediaType, DNSMediaType)
	assertStatus(t, resp2, http.StatusBadRequest)
	_ = readBody(t, resp2)
	if e, ok := rec.last(); !ok || e.status != http.StatusBadRequest || e.err == nil {
		t.Errorf("after 400: last log = %+v ok=%v", e, ok)
	}
	if e, _ := rec.last(); e.err != nil && !errors.Is(e.err, dnscore.ErrQueryMalformed) {
		t.Errorf("logged err = %v, want ErrQueryMalformed", e.err)
	}
}

// TestLogger_DoesNotReceiveBodies guarantees we never pass request/response
// bodies to the Logger signature (it only takes scalars); this is a structural
// guard: if it compiles, the contract holds. We assert the recorded entry for
// a 200 contains no body bytes by type.
func TestLogger_NoBodies(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)
	rec := &recordingLogger{}
	h := newHandler(resolver, rec.log, nil)
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	resp := doPOST(t, ts, buildQuery(t, "example.com.", dns.TypeA), DNSMediaType, DNSMediaType)
	_ = readBody(t, resp)

	e, ok := rec.last()
	if !ok {
		t.Fatal("no log entry recorded")
	}
	// The entry struct has no []byte field by design; this just exercises it.
	if e.method != http.MethodPost || e.path != QueryPath {
		t.Errorf("log entry = %+v, want POST /dns-query", e)
	}
}

// --- context cancellation (best-effort 502) ------------------------------

// TestRequestContextCancelled_502 exercises the handler's context-cancellation
// branch deterministically: we invoke ServeHTTP directly with a request whose
// context is already cancelled, pointing at a live upstream (so resolution
// would otherwise succeed). The resolver observes the cancelled ctx on its
// upstream leg and returns context.Canceled, which the handler maps to 502.
func TestRequestContextCancelled_502(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)

	query := buildQuery(t, "example.com.", dns.TypeA)
	req := httptest.NewRequest(http.MethodPost, QueryPath, bytes.NewReader(query))
	req.Header.Set("Content-Type", DNSMediaType)

	// Pre-cancel the request context before the handler runs.
	ctx, cancel := context.WithCancel(req.Context())
	cancel()
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	Handler(resolver).ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want %d (502 on cancelled context)", rec.Code, http.StatusBadGateway)
	}
}

// --- static resolution still works end-to-end ----------------------------

// TestStaticResolution end-to-end: a resolver with a static entry answers
// without touching the network, and the handler still returns 200.
func TestStaticResolution(t *testing.T) {
	resolver, err := dnscore.New(dnscore.Options{
		Static:   map[string][]net.IP{"gw.local.": {net.ParseIP("10.0.0.1")}},
		Upstream: []dnscore.UpstreamSpec{{Protocol: dnscore.UpstreamUDP, Address: "127.0.0.1:1"}}, // never reached
		Timeout:  100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("dnscore.New: %v", err)
	}
	ts := newTestServer(t, resolver)

	query := buildQuery(t, "gw.local.", dns.TypeA)
	resp := doPOST(t, ts, query, DNSMediaType, DNSMediaType)
	assertStatus(t, resp, http.StatusOK)
	m := mustUnpack(t, readBody(t, resp))
	assertHasA(t, m, "10.0.0.1")
}

// --- decodeDNSParam unit test -------------------------------------------

func TestDecodeDNSParam(t *testing.T) {
	want := []byte{0xDE, 0xAD, 0xBE, 0xEF}

	// Unpadded (RFC form).
	raw := base64.RawURLEncoding.EncodeToString(want)
	got, err := decodeDNSParam(raw)
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("decode unpadded: got %v err=%v, want %v", got, err, want)
	}

	// Padded (tolerated).
	padded := base64.URLEncoding.EncodeToString(want)
	got, err = decodeDNSParam(padded)
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("decode padded: got %v err=%v, want %v", got, err, want)
	}

	// Invalid -> error.
	if _, err := decodeDNSParam("@@@"); err == nil {
		t.Error("decode @@@: expected error")
	}
}

// --- content-type helper unit tests --------------------------------------

func TestIsDNSMediaType(t *testing.T) {
	cases := []struct {
		ct   string
		want bool
	}{
		{DNSMediaType, true},
		{"application/dns-message; charset=utf-8", true},
		{"APPLICATION/DNS-MESSAGE", true},
		{" application/dns-message ", true},
		{"application/json", false},
		{"", false},
		{"application/dns-message-v2", false},
	}
	for _, c := range cases {
		if got := isDNSMediaType(c.ct); got != c.want {
			t.Errorf("isDNSMediaType(%q) = %v, want %v", c.ct, got, c.want)
		}
	}
}

func TestAcceptsDNSMessage(t *testing.T) {
	cases := []struct {
		accept string
		want   bool
	}{
		{"", true}, // absent = accept anything
		{DNSMediaType, true},
		{"*/*", true},
		{"application/*", true},
		{"text/html, application/dns-message", true},
		{"text/html, */*;q=0.1", true},
		{"text/html", false},
		{"application/json", false},
		{"text/html, application/json", false},
	}
	for _, c := range cases {
		if got := acceptsDNSMessage(c.accept); got != c.want {
			t.Errorf("acceptsDNSMessage(%q) = %v, want %v", c.accept, got, c.want)
		}
	}
}

// --- readCapped unit tests ------------------------------------------------

func TestReadCapped(t *testing.T) {
	at := bytes.Repeat([]byte{0x41}, maxBodyBytes)
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(at))
	body, ok := readCapped(req, maxBodyBytes)
	if !ok {
		t.Error("body exactly at cap should be accepted")
	}
	if len(body) != maxBodyBytes {
		t.Errorf("body len = %d, want %d", len(body), maxBodyBytes)
	}

	over := bytes.Repeat([]byte{0x41}, maxBodyBytes+1)
	req2 := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(over))
	if _, ok := readCapped(req2, maxBodyBytes); ok {
		t.Error("body over cap should be rejected")
	}
}

// Compile-time assertion that the test's recordingLogger implements Logger.
var _ Logger = (&recordingLogger{}).log

// --- DebugLogger seam ----------------------------------------------------

// recordingDebugLogger captures each DebugLogger call for assertions in tests.
// It is the debug-log analogue of recordingLogger.
type recordingDebugLogger struct {
	mu      sync.Mutex
	records []DebugRecord
}

func (l *recordingDebugLogger) record(r DebugRecord) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.records = append(l.records, r)
}

func (l *recordingDebugLogger) last() (DebugRecord, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.records) == 0 {
		return DebugRecord{}, false
	}
	return l.records[len(l.records)-1], true
}

// count returns the number of debug records captured so far, under the lock so
// it is safe to call from any goroutine.
func (l *recordingDebugLogger) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.records)
}

// snapshot returns a copy of the recorded debug records, under the lock.
func (l *recordingDebugLogger) snapshot() []DebugRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]DebugRecord, len(l.records))
	copy(out, l.records)
	return out
}

// Compile-time assertion that the test's recordingDebugLogger implements DebugLogger.
var _ DebugLogger = (&recordingDebugLogger{}).record

// TestDebug_RecordsQuery wires a recording DebugLogger and confirms a
// successful A query is captured with parsed name/type, the 200 status, the
// loopback source IP, and a non-placeholder destination IP (httptest.Server
// populates http.LocalAddrContextKey).
func TestDebug_RecordsQuery(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)

	rec := &recordingDebugLogger{}
	h := HandlerWithLoggerAndDebug(resolver, nil, rec.record)
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	query := buildQuery(t, "example.com.", dns.TypeA)
	resp := doPOST(t, ts, query, DNSMediaType, DNSMediaType)
	assertStatus(t, resp, http.StatusOK)
	_ = readBody(t, resp)

	got, ok := rec.last()
	if !ok {
		t.Fatal("no debug record recorded")
	}
	if got.Method != http.MethodPost {
		t.Errorf("Method = %q, want POST", got.Method)
	}
	if got.Name != "example.com" {
		t.Errorf("Name = %q, want %q", got.Name, "example.com")
	}
	if got.Qtype != "A" {
		t.Errorf("Qtype = %q, want %q", got.Qtype, "A")
	}
	if got.Status != http.StatusOK {
		t.Errorf("Status = %d, want 200", got.Status)
	}
	if got.Err != nil {
		t.Errorf("Err = %v, want nil", got.Err)
	}
	if got.SourceIP != "127.0.0.1" {
		t.Errorf("SourceIP = %q, want %q", got.SourceIP, "127.0.0.1")
	}
	if got.DestIP == "-" || got.DestIP == "" {
		t.Errorf("DestIP = %q, want a non-placeholder local IP", got.DestIP)
	}
}

// TestDebug_MalformedQuery confirms a malformed DNS query still emits exactly
// one debug record with placeholder name/type and the 400 status.
func TestDebug_MalformedQuery(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)

	rec := &recordingDebugLogger{}
	h := HandlerWithLoggerAndDebug(resolver, nil, rec.record)
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	resp := doPOST(t, ts, []byte{0x00, 0x01, 0xff}, DNSMediaType, DNSMediaType)
	assertStatus(t, resp, http.StatusBadRequest)
	_ = readBody(t, resp)

	got, ok := rec.last()
	if !ok {
		t.Fatal("no debug record recorded")
	}
	if got.Name != "-" {
		t.Errorf("Name = %q, want %q", got.Name, "-")
	}
	if got.Qtype != "-" {
		t.Errorf("Qtype = %q, want %q", got.Qtype, "-")
	}
	if got.Status != http.StatusBadRequest {
		t.Errorf("Status = %d, want 400", got.Status)
	}
}

// TestDebug_XForwardedFor confirms the SourceIP is taken from the first entry
// of the X-Forwarded-For header when present.
func TestDebug_XForwardedFor(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)

	rec := &recordingDebugLogger{}
	h := HandlerWithLoggerAndDebug(resolver, nil, rec.record)
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	query := buildQuery(t, "example.com.", dns.TypeA)
	req, err := http.NewRequest(http.MethodPost, ts.URL+QueryPath, bytes.NewReader(query))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", DNSMediaType)
	req.Header.Set("Accept", DNSMediaType)
	req.Header.Set("X-Forwarded-For", "203.0.0.1, 10.0.0.1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	_ = readBody(t, resp)

	got, ok := rec.last()
	if !ok {
		t.Fatal("no debug record recorded")
	}
	if got.SourceIP != "203.0.0.1" {
		t.Errorf("SourceIP = %q, want %q", got.SourceIP, "203.0.0.1")
	}
}

// TestDebug_OffWhenNil confirms that a nil dbg keeps debug logging off without
// panicking and that the handler still serves a normal 200.
func TestDebug_OffWhenNil(t *testing.T) {
	addr := newDNSServer(t)
	resolver := newResolver(t, addr)

	h := HandlerWithLoggerAndDebug(resolver, nil, nil)
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	query := buildQuery(t, "example.com.", dns.TypeA)
	resp := doPOST(t, ts, query, DNSMediaType, DNSMediaType)
	assertStatus(t, resp, http.StatusOK)
	_ = readBody(t, resp)
}

// --- multi-profile handler (HandlerWithProfiles) -------------------------

// newStaticResolver builds a *dnscore.Resolver that owns a private static map
// and falls back to a never-reached upstream. It is the per-profile resolver
// builder for multi-profile tests, mirroring TestStaticResolution's approach so
// each profile can carry a distinct, provable static entry.
func newStaticResolver(t *testing.T, static map[string][]net.IP) *dnscore.Resolver {
	t.Helper()
	r, err := dnscore.New(dnscore.Options{
		Static:   static,
		Upstream: []dnscore.UpstreamSpec{{Protocol: dnscore.UpstreamUDP, Address: "127.0.0.1:1"}},
		Timeout:  100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("dnscore.New: %v", err)
	}
	return r
}

// newMultiServer is the multi-profile analogue of newTestServer: it wraps a
// HandlerWithProfiles over the given runtimes map (which must already include a
// "default" key) in an httptest.Server. log and dbg default to nil; callers
// that need a recording logger/debugger should pass them explicitly and build
// their own server, but for the common 200/404 path cases this is the shortcut.
// The server is registered for cleanup.
func newMultiServer(t *testing.T, runtimes map[string]ProfileRuntime) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(HandlerWithProfiles(runtimes, "default", nil, nil))
	t.Cleanup(ts.Close)
	return ts
}

// doPOSTPath issues a POST to the given path on srv with DNS media type on both
// Content-Type and Accept. It is the multi-profile analogue of doPOST that lets
// the caller pick an arbitrary path (e.g. /work/dns-query).
func doPOSTPath(t *testing.T, srv *httptest.Server, path string, body []byte) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", DNSMediaType)
	req.Header.Set("Accept", DNSMediaType)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	return resp
}

// doGETPath issues a GET to the given path (with a ?dns=<enc> query) on srv.
func doGETPath(t *testing.T, srv *httptest.Server, path, dnsParam string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+path+"?dns="+dnsParam, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	return resp
}

// TestMulti_DefaultPath mirrors TestPOST_HappyPath against the multi-profile
// handler: a POST to the bare /dns-query must be served by the default profile.
func TestMulti_DefaultPath(t *testing.T) {
	addr := newDNSServer(t)
	defaultR := newResolver(t, addr)

	runtimes := map[string]ProfileRuntime{
		"default": {Resolver: defaultR, DebugEnabled: true},
		"work":    {Resolver: newResolver(t, addr), DebugEnabled: true},
	}
	ts := newMultiServer(t, runtimes)

	query := buildQuery(t, "example.com.", dns.TypeA)
	resp := doPOSTPath(t, ts, QueryPath, query)
	assertStatus(t, resp, http.StatusOK)
	if got := resp.Header.Get("Content-Type"); got != DNSMediaType {
		t.Errorf("Content-Type = %q, want %q", got, DNSMediaType)
	}
	m := mustUnpack(t, readBody(t, resp))
	assertHasA(t, m, "192.0.2.53")
}

// TestMulti_NamedPathGET proves profile selection by giving the "work" profile
// a private static entry (work.local -> 198.51.100.10) the default profile
// lacks, and asserting that IP is returned via GET /work/dns-query.
func TestMulti_NamedPathGET(t *testing.T) {
	addr := newDNSServer(t)
	defaultR := newResolver(t, addr)

	workR := newStaticResolver(t, map[string][]net.IP{
		"work.local.": {net.ParseIP("198.51.100.10")},
	})

	runtimes := map[string]ProfileRuntime{
		"default": {Resolver: defaultR, DebugEnabled: true},
		"work":    {Resolver: workR, DebugEnabled: true},
	}
	ts := httptest.NewServer(HandlerWithProfiles(runtimes, "default", nil, nil))
	t.Cleanup(ts.Close)

	enc := base64.RawURLEncoding.EncodeToString(buildQuery(t, "work.local.", dns.TypeA))
	resp := doGETPath(t, ts, "/work/dns-query", enc)
	assertStatus(t, resp, http.StatusOK)
	m := mustUnpack(t, readBody(t, resp))
	assertHasA(t, m, "198.51.100.10")
}

// TestMulti_NamedPathPOST is the POST twin of TestMulti_NamedPathGET: the work
// profile's static entry is served via POST /work/dns-query.
func TestMulti_NamedPathPOST(t *testing.T) {
	addr := newDNSServer(t)
	defaultR := newResolver(t, addr)

	workR := newStaticResolver(t, map[string][]net.IP{
		"work.local.": {net.ParseIP("198.51.100.10")},
	})

	runtimes := map[string]ProfileRuntime{
		"default": {Resolver: defaultR, DebugEnabled: true},
		"work":    {Resolver: workR, DebugEnabled: true},
	}
	ts := httptest.NewServer(HandlerWithProfiles(runtimes, "default", nil, nil))
	t.Cleanup(ts.Close)

	query := buildQuery(t, "work.local.", dns.TypeA)
	resp := doPOSTPath(t, ts, "/work/dns-query", query)
	assertStatus(t, resp, http.StatusOK)
	m := mustUnpack(t, readBody(t, resp))
	assertHasA(t, m, "198.51.100.10")
}

// TestMulti_UnknownProfile404 confirms a well-formed /<profile>/dns-query
// shape whose profile is not in the map yields 404.
func TestMulti_UnknownProfile404(t *testing.T) {
	addr := newDNSServer(t)
	defaultR := newResolver(t, addr)

	runtimes := map[string]ProfileRuntime{
		"default": {Resolver: defaultR, DebugEnabled: true},
	}
	ts := newMultiServer(t, runtimes)

	resp := doPOSTPath(t, ts, "/nope/dns-query", buildQuery(t, "example.com.", dns.TypeA))
	assertStatus(t, resp, http.StatusNotFound)
	_ = readBody(t, resp)
}

// TestMulti_BadPathForms404 is a table of malformed paths that must all 404.
// These are rejected by the path parser before any profile lookup happens.
func TestMulti_BadPathForms404(t *testing.T) {
	addr := newDNSServer(t)
	defaultR := newResolver(t, addr)

	runtimes := map[string]ProfileRuntime{
		"default": {Resolver: defaultR, DebugEnabled: true},
	}
	ts := newMultiServer(t, runtimes)

	bad := []string{
		"/dns-query/dns-query",
		"/a/b/dns-query",
		"/foo",
		"//dns-query",
		"/work/dns-query/extra",
	}
	query := buildQuery(t, "example.com.", dns.TypeA)
	for _, path := range bad {
		resp := doPOSTPath(t, ts, path, query)
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("path %q: status = %d, want 404", path, resp.StatusCode)
		}
		_ = readBody(t, resp)
	}
}

// TestMulti_DefaultProfileStillServesStatic confirms the default profile's own
// static entry resolves at the bare /dns-query path.
func TestMulti_DefaultProfileStillServesStatic(t *testing.T) {
	defaultR := newStaticResolver(t, map[string][]net.IP{
		"gw.local.": {net.ParseIP("10.0.0.1")},
	})

	runtimes := map[string]ProfileRuntime{
		"default": {Resolver: defaultR, DebugEnabled: true},
	}
	ts := newMultiServer(t, runtimes)

	query := buildQuery(t, "gw.local.", dns.TypeA)
	resp := doPOSTPath(t, ts, QueryPath, query)
	assertStatus(t, resp, http.StatusOK)
	m := mustUnpack(t, readBody(t, resp))
	assertHasA(t, m, "10.0.0.1")
}

// TestMulti_PerProfileDebugGate wires a map where default has DebugEnabled
// false and work has DebugEnabled true, with a single shared recording
// DebugLogger, and asserts exactly one debug record is emitted (from work) when
// both paths are hit — proving the gate is per-profile, not global.
func TestMulti_PerProfileDebugGate(t *testing.T) {
	addr := newDNSServer(t)
	defaultR := newResolver(t, addr)
	workR := newStaticResolver(t, map[string][]net.IP{
		"work.local.": {net.ParseIP("198.51.100.10")},
	})

	rec := &recordingDebugLogger{}
	runtimes := map[string]ProfileRuntime{
		"default": {Resolver: defaultR, DebugEnabled: false},
		"work":    {Resolver: workR, DebugEnabled: true},
	}
	ts := httptest.NewServer(HandlerWithProfiles(runtimes, "default", nil, rec.record))
	t.Cleanup(ts.Close)

	// Hit the default path first (debug off for this profile) — no record.
	resp := doPOSTPath(t, ts, QueryPath, buildQuery(t, "example.com.", dns.TypeA))
	assertStatus(t, resp, http.StatusOK)
	_ = readBody(t, resp)
	if got := rec.count(); got != 0 {
		t.Errorf("after default path (debug off): %d debug records, want 0", got)
	}

	// Hit the work path (debug on) — exactly one record, carrying Profile ==
	// "work".
	resp2 := doPOSTPath(t, ts, "/work/dns-query", buildQuery(t, "work.local.", dns.TypeA))
	assertStatus(t, resp2, http.StatusOK)
	_ = readBody(t, resp2)
	if got := rec.count(); got != 1 {
		t.Fatalf("after work path (debug on): %d debug records, want 1", got)
	}
	records := rec.snapshot()
	if records[0].Profile != "work" {
		t.Errorf("debug record Profile = %q, want %q", records[0].Profile, "work")
	}
}

// TestHandlerWithProfiles_ConstructorPanics covers the three panic conditions:
// nil/empty runtimes, a defaultKey absent from runtimes, and a runtime entry
// with a nil resolver.
func TestHandlerWithProfiles_ConstructorPanics(t *testing.T) {
	addr := newDNSServer(t)
	good := newResolver(t, addr)

	cases := []struct {
		name     string
		runtimes map[string]ProfileRuntime
		def      string
	}{
		{"nil runtimes", nil, "default"},
		{"empty runtimes", map[string]ProfileRuntime{}, "default"},
		{"missing defaultKey", map[string]ProfileRuntime{
			"work": {Resolver: good, DebugEnabled: true},
		}, "default"},
		{"nil resolver entry", map[string]ProfileRuntime{
			"default": {Resolver: nil, DebugEnabled: true},
		}, "default"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r == nil {
					t.Fatalf("HandlerWithProfiles(%v) did not panic", c.name)
				}
			}()
			_ = HandlerWithProfiles(c.runtimes, c.def, nil, nil)
		})
	}
}

// --- profileFromPath unit tests ------------------------------------------

// TestProfileFromPath locks in the path-parsing contract for the multi-profile
// router: the bare path is the default, a single-segment prefix is a named
// profile, and every other shape is rejected.
func TestProfileFromPath(t *testing.T) {
	cases := []struct {
		path        string
		wantProfile string
		wantDefault bool
		wantOK      bool
	}{
		{"/dns-query", "", true, true},
		{"/work/dns-query", "work", false, true},
		{"/a/dns-query", "a", false, true},
		{"/dns-query/dns-query", "dns-query", false, true}, // 404 happens via map miss, not here
		{"/a/b/dns-query", "", false, false},
		{"/foo", "", false, false},
		{"//dns-query", "", false, false},
		{"/work/dns-query/extra", "", false, false},
		{"/dns-query/extra", "", false, false},
		{"", "", false, false},
		{"/dns-query/", "", false, false},
	}
	for _, c := range cases {
		gotProfile, gotDefault, gotOK := profileFromPath(c.path)
		if gotProfile != c.wantProfile || gotDefault != c.wantDefault || gotOK != c.wantOK {
			t.Errorf("profileFromPath(%q) = (%q, %v, %v), want (%q, %v, %v)",
				c.path, gotProfile, gotDefault, gotOK,
				c.wantProfile, c.wantDefault, c.wantOK)
		}
	}
}
