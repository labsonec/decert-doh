package dnscore

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"decert-doh/internal/config"
)

// --- test helpers --------------------------------------------------------

// mustBuildQuery builds a wire-format DNS query for (name, qtype, class) and
// fails the test on error.
func mustBuildQuery(t *testing.T, name string, qtype uint16, class ...uint16) []byte {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	if len(class) == 1 {
		q.Question[0].Qclass = class[0]
	}
	raw, err := q.Pack()
	if err != nil {
		t.Fatalf("pack query %s %d: %v", name, qtype, err)
	}
	return raw
}

// unpackAnswer parses a wire-format answer and fails the test on error.
func unpackAnswer(t *testing.T, raw []byte) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	if err := m.Unpack(raw); err != nil {
		t.Fatalf("unpack answer: %v", err)
	}
	return m
}

// assertRcode fails the test if m's Rcode differs from want.
func assertRcode(t *testing.T, m *dns.Msg, want int) {
	t.Helper()
	if m.Rcode != want {
		t.Errorf("Rcode = %d (%s), want %d (%s)", m.Rcode, dns.RcodeToString[m.Rcode], want, dns.RcodeToString[want])
	}
}

// assertResponseBit fails unless m.Response is true.
func assertResponseBit(t *testing.T, m *dns.Msg) {
	t.Helper()
	if !m.Response {
		t.Errorf("Response bit = false, want true")
	}
}

// assertHasARecord fails unless m contains an A RR matching the given IP.
func assertHasARecord(t *testing.T, m *dns.Msg, wantIP string) {
	t.Helper()
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok && a.A.String() == wantIP {
			return
		}
	}
	t.Errorf("answer missing A %s; got %d RRs: %v", wantIP, len(m.Answer), m.Answer)
}

// assertHasAAAARecord fails unless m contains an AAAA RR matching the given IP.
func assertHasAAAARecord(t *testing.T, m *dns.Msg, wantIP string) {
	t.Helper()
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.AAAA); ok && a.AAAA.String() == wantIP {
			return
		}
	}
	t.Errorf("answer missing AAAA %s; got %d RRs: %v", wantIP, len(m.Answer), m.Answer)
}

// testResolver builds a Resolver with the given static map and upstreams,
// failing the test on construction error. For convenience the upstream list is
// accepted as plain "host:port" strings (the UDP-only case that ~15 existing
// tests already use); each is wrapped into a udp UpstreamSpec.
func testResolver(t *testing.T, static map[string][]net.IP, upstream []string) *Resolver {
	t.Helper()
	specs := make([]UpstreamSpec, 0, len(upstream))
	for _, addr := range upstream {
		specs = append(specs, UpstreamSpec{Protocol: UpstreamUDP, Address: addr})
	}
	r, err := New(Options{
		Static:   static,
		Upstream: specs,
		Timeout:  500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r
}

// --- static resolution tests --------------------------------------------

func TestResolve_StaticExactA(t *testing.T) {
	r := testResolver(t, map[string][]net.IP{
		"gw.local.": {net.ParseIP("10.0.0.1")},
	}, []string{"1.1.1.1:53"})

	raw := mustBuildQuery(t, "gw.local.", dns.TypeA)
	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	m := unpackAnswer(t, ans)
	assertResponseBit(t, m)
	assertRcode(t, m, dns.RcodeSuccess)
	assertHasARecord(t, m, "10.0.0.1")
	if len(m.Answer) != 1 {
		t.Errorf("len(Answer) = %d, want 1", len(m.Answer))
	}
	// Question should be echoed back.
	if len(m.Question) != 1 || m.Question[0].Name != "gw.local." {
		t.Errorf("Question = %+v, want gw.local.", m.Question)
	}
	// TTL should match DefaultTTL seconds.
	if a, ok := m.Answer[0].(*dns.A); ok {
		wantTTL := uint32(DefaultTTL / time.Second)
		if a.Hdr.Ttl != wantTTL {
			t.Errorf("TTL = %d, want %d", a.Hdr.Ttl, wantTTL)
		}
	}
}

func TestResolve_StaticCaseInsensitive(t *testing.T) {
	r := testResolver(t, map[string][]net.IP{
		"gw.local.": {net.ParseIP("10.0.0.1")},
	}, []string{"1.1.1.1:53"})

	for _, name := range []string{"GW.LOCAL.", "Gw.Local.", "gw.LOCAL."} {
		raw := mustBuildQuery(t, name, dns.TypeA)
		ans, err := r.Resolve(context.Background(), raw)
		if err != nil {
			t.Fatalf("Resolve %s: %v", name, err)
		}
		m := unpackAnswer(t, ans)
		assertRcode(t, m, dns.RcodeSuccess)
		assertHasARecord(t, m, "10.0.0.1")
	}
}

func TestResolve_StaticWildcardSingleLabel(t *testing.T) {
	r := testResolver(t, map[string][]net.IP{
		"*.svc.cluster.local.": {net.ParseIP("10.0.0.10")},
	}, []string{"1.1.1.1:53"})

	raw := mustBuildQuery(t, "a.svc.cluster.local.", dns.TypeA)
	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	m := unpackAnswer(t, ans)
	assertRcode(t, m, dns.RcodeSuccess)
	assertHasARecord(t, m, "10.0.0.10")
}

func TestResolve_StaticWildcardMultiLabel(t *testing.T) {
	r := testResolver(t, map[string][]net.IP{
		"*.svc.cluster.local.": {net.ParseIP("10.0.0.10")},
	}, []string{"1.1.1.1:53"})

	raw := mustBuildQuery(t, "x.y.svc.cluster.local.", dns.TypeA)
	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	m := unpackAnswer(t, ans)
	assertRcode(t, m, dns.RcodeSuccess)
	assertHasARecord(t, m, "10.0.0.10")
}

// TestResolve_StaticWildcardLabelBoundary verifies the wildcard does not match
// names that merely string-share the suffix without a label boundary
// (e.g. "asvc.cluster.local." must NOT match "*.svc.cluster.local.").
func TestResolve_StaticWildcardLabelBoundary(t *testing.T) {
	// Build the Resolver directly (with no upstream) so a static miss surfaces
	// as ErrNoUpstream rather than a flaky network hit.
	r, err := New(Options{
		Static: map[string][]net.IP{
			"*.svc.cluster.local.": {net.ParseIP("10.0.0.10")},
		},
		// New rejects empty Upstream; use a placeholder, then clear the built
		// transports to exercise the Resolve() guard for the no-upstream miss
		// path.
		Upstream: []UpstreamSpec{{Protocol: UpstreamUDP, Address: "1.1.1.1:53"}},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r.upstreams = nil
	r.opts.Timeout = 500 * time.Millisecond

	for _, name := range []string{"asvc.cluster.local.", "svc.cluster.local."} {
		raw := mustBuildQuery(t, name, dns.TypeA)
		_, err := r.Resolve(context.Background(), raw)
		if !errors.Is(err, ErrNoUpstream) {
			t.Errorf("Resolve %s: err = %v, want ErrNoUpstream (must not match wildcard)", name, err)
		}
	}
}

func TestResolve_StaticNODATAFamilyMismatch(t *testing.T) {
	// Wildcard configured IPv4-only. An AAAA query for a matched name must
	// return NOERROR with an empty answer (NODATA), not fall through.
	r := testResolver(t, map[string][]net.IP{
		"*.svc.cluster.local.": {net.ParseIP("10.0.0.10")},
	}, []string{"1.1.1.1:53"})

	raw := mustBuildQuery(t, "a.svc.cluster.local.", dns.TypeAAAA)
	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	m := unpackAnswer(t, ans)
	assertRcode(t, m, dns.RcodeSuccess)
	if len(m.Answer) != 0 {
		t.Errorf("NODATA: len(Answer) = %d, want 0 (got %v)", len(m.Answer), m.Answer)
	}
	if len(m.Question) != 1 {
		t.Errorf("NODATA: len(Question) = %d, want 1", len(m.Question))
	}
}

func TestResolve_StaticAAAAHit(t *testing.T) {
	r := testResolver(t, map[string][]net.IP{
		"v6.local.": {net.ParseIP("fd00::10")},
	}, []string{"1.1.1.1:53"})

	raw := mustBuildQuery(t, "v6.local.", dns.TypeAAAA)
	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	m := unpackAnswer(t, ans)
	assertRcode(t, m, dns.RcodeSuccess)
	assertHasAAAARecord(t, m, "fd00::10")
}

func TestResolve_StaticDualStackPicksFamily(t *testing.T) {
	r := testResolver(t, map[string][]net.IP{
		"dual.local.": {net.ParseIP("10.0.0.1"), net.ParseIP("fd00::1")},
	}, []string{"1.1.1.1:53"})

	// A returns only the v4.
	rawA := mustBuildQuery(t, "dual.local.", dns.TypeA)
	mA := unpackAnswer(t, mustResolve(t, r, rawA))
	assertRcode(t, mA, dns.RcodeSuccess)
	assertHasARecord(t, mA, "10.0.0.1")
	for _, rr := range mA.Answer {
		if _, ok := rr.(*dns.AAAA); ok {
			t.Errorf("A query returned an AAAA record: %v", rr)
		}
	}

	// AAAA returns only the v6.
	rawAAAA := mustBuildQuery(t, "dual.local.", dns.TypeAAAA)
	mAAAA := unpackAnswer(t, mustResolve(t, r, rawAAAA))
	assertRcode(t, mAAAA, dns.RcodeSuccess)
	assertHasAAAARecord(t, mAAAA, "fd00::1")
	for _, rr := range mAAAA.Answer {
		if _, ok := rr.(*dns.A); ok {
			t.Errorf("AAAA query returned an A record: %v", rr)
		}
	}
}

func mustResolve(t *testing.T, r *Resolver, raw []byte) []byte {
	t.Helper()
	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	return ans
}

func TestResolve_StaticExactBeatsWildcard(t *testing.T) {
	// Both an exact and a wildcard match the same name; exact wins.
	r := testResolver(t, map[string][]net.IP{
		"gw.local.": {net.ParseIP("10.0.0.1")},
		"*.local.":  {net.ParseIP("10.0.0.99")},
	}, []string{"1.1.1.1:53"})

	raw := mustBuildQuery(t, "gw.local.", dns.TypeA)
	m := unpackAnswer(t, mustResolve(t, r, raw))
	assertHasARecord(t, m, "10.0.0.1")
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok && a.A.String() == "10.0.0.99" {
			t.Errorf("exact should beat wildcard; got wildcard IP 10.0.0.99")
		}
	}
}

func TestResolve_StaticMissNoUpstream(t *testing.T) {
	// Build a Resolver directly so we can have an empty upstream (New rejects
	// this, but Resolve must still guard correctly).
	r := &Resolver{
		opts:   Options{Timeout: 200 * time.Millisecond},
		static: map[string][]net.IP{"gw.local.": {net.ParseIP("10.0.0.1")}},
	}
	raw := mustBuildQuery(t, "other.example.", dns.TypeA)
	_, err := r.Resolve(context.Background(), raw)
	if !errors.Is(err, ErrNoUpstream) {
		t.Errorf("err = %v, want ErrNoUpstream", err)
	}
}

func TestResolve_NonAAAAFallsThrough(t *testing.T) {
	// Non-A/AAAA on a static name must fall through to upstream (no static
	// synthesis for, e.g., MX). We verify fall-through by pointing at a fake
	// upstream server and asserting the proxied answer is returned.
	srv := newFakeDNSServer(t, dns.TypeMX)
	r := testResolver(t, map[string][]net.IP{
		"gw.local.": {net.ParseIP("10.0.0.1")},
	}, []string{srv.addr})

	raw := mustBuildQuery(t, "gw.local.", dns.TypeMX)
	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	m := unpackAnswer(t, ans)
	// The fake server echoes the question with an MX RR; just assert we got
	// the proxied message through (Rcode Success, has an Answer).
	assertRcode(t, m, dns.RcodeSuccess)
	if len(m.Answer) == 0 {
		t.Errorf("expected proxied MX answer, got none")
	}
	// And it must NOT be a synthesized A record.
	for _, rr := range m.Answer {
		if _, ok := rr.(*dns.A); ok {
			t.Errorf("MX query should not synthesize an A record: %v", rr)
		}
	}
}

func TestResolve_MalformedQuery(t *testing.T) {
	r := testResolver(t, nil, []string{"1.1.1.1:53"})
	// Truncated junk that cannot be a DNS message.
	_, err := r.Resolve(context.Background(), []byte{0x00, 0x01})
	if !errors.Is(err, ErrQueryMalformed) {
		t.Errorf("err = %v, want ErrQueryMalformed", err)
	}
}

// TestResolve_ZeroQuestionFallsThrough verifies the documented behavior for a
// query with no questions: it is forwarded to upstream (not synthesized as an
// error by us). Whatever the upstream does with it is the upstream's call; we
// only assert that Resolve forwards successfully and returns an answer.
func TestResolve_ZeroQuestionFallsThrough(t *testing.T) {
	srv := newFakeDNSServer(t, dns.TypeA)
	r := testResolver(t, nil, []string{srv.addr})

	q := new(dns.Msg)
	q.Id = 0x7777
	q.RecursionDesired = true
	raw, err := q.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v (expected forward to upstream)", err)
	}
	// We got a wire-format answer back, proving it was forwarded (a static
	// synthesis path would have been impossible for a zero-question query).
	m := unpackAnswer(t, ans)
	if m.Id != 0x7777 {
		t.Errorf("Id = %#x, want 7777 (forwarded echo)", m.Id)
	}
}

// TestResolve_CtxAlreadyExpired verifies Resolve honors a pre-expired ctx.
func TestResolve_CtxAlreadyExpired(t *testing.T) {
	r := testResolver(t, map[string][]net.IP{"gw.local.": {net.ParseIP("10.0.0.1")}}, []string{"1.1.1.1:53"})
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Nanosecond)
	defer cancel()
	time.Sleep(2 * time.Millisecond) // ensure expired

	// Static path runs before ctx checks beyond the initial ctx.Err(); a static
	// hit will still succeed because synthesis is in-memory and not ctx-bound.
	// Use a non-static name to exercise the upstream path where ctx matters.
	raw := mustBuildQuery(t, "nonexistent.example.", dns.TypeA)
	_, err := r.Resolve(ctx, raw)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want context.DeadlineExceeded", err)
	}
}

// --- upstream proxy tests ------------------------------------------------

// newFakeDNSServer starts an in-process UDP DNS server that responds to any
// query for the given qtype with a canned RR. It returns the server address
// (host:port) and registers t.Cleanup to shut it down.
func newFakeDNSServer(t *testing.T, cannedQtype uint16) *fakeServer {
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
			switch cannedQtype {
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
			case dns.TypeMX:
				resp.Answer = append(resp.Answer, &dns.MX{
					Hdr:        dns.RR_Header{Name: q.Name, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 30},
					Preference: 10,
					Mx:         "mail.example.",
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
	return &fakeServer{addr: addr, t: t}
}

type fakeServer struct {
	addr string
	t    *testing.T
}

func TestResolve_UpstreamProxySuccess(t *testing.T) {
	srv := newFakeDNSServer(t, dns.TypeA)
	r := testResolver(t, nil, []string{srv.addr})

	raw := mustBuildQuery(t, "example.com.", dns.TypeA)
	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	m := unpackAnswer(t, ans)
	assertRcode(t, m, dns.RcodeSuccess)
	assertHasARecord(t, m, "192.0.2.53")
}

func TestResolve_UpstreamFailover(t *testing.T) {
	srv := newFakeDNSServer(t, dns.TypeA)
	// First upstream is a closed port on the loopback (high chance refused/
	// unreachable); second is the working server.
	r := testResolver(t, nil, []string{"127.0.0.1:1", srv.addr})

	raw := mustBuildQuery(t, "example.com.", dns.TypeA)
	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	m := unpackAnswer(t, ans)
	assertRcode(t, m, dns.RcodeSuccess)
	assertHasARecord(t, m, "192.0.2.53")
}

func TestResolve_UpstreamAllDead(t *testing.T) {
	// Two unreachable addresses: a closed port and a non-routable test-net IP
	// with a short timeout. Both should fail quickly.
	r := testResolver(t, nil, []string{"127.0.0.1:1", "127.0.0.1:2"})
	r.opts.Timeout = 150 * time.Millisecond

	raw := mustBuildQuery(t, "example.com.", dns.TypeA)
	_, err := r.Resolve(context.Background(), raw)
	if !errors.Is(err, ErrUpstream) {
		t.Errorf("err = %v, want ErrUpstream", err)
	}
}

// newServfailDNSServer starts an in-process UDP DNS server that always replies
// with RcodeServerFailure (SERVFAIL). It is used to exercise the SERVFAIL-
// triggers-rotation branch of proxyUpstream, which is distinct from the
// transport-error rotation covered by TestResolve_UpstreamFailover.
func newServfailDNSServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	addr := pc.LocalAddr().String()
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetRcode(req, dns.RcodeServerFailure)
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

// TestResolve_UpstreamServfailFailover verifies that an upstream replying with
// RcodeServerFailure is treated as a failure and the resolver rotates to the
// next configured upstream, ultimately returning a successful answer. This
// documents the documented-but-previously-untested SERVFAIL-rotation branch.
func TestResolve_UpstreamServfailFailover(t *testing.T) {
	bad := newServfailDNSServer(t)
	good := newFakeDNSServer(t, dns.TypeA)
	// First upstream always SERVFAILs; second answers. The resolver must skip
	// the SERVFAIL and return the working upstream's answer.
	r := testResolver(t, nil, []string{bad, good.addr})

	raw := mustBuildQuery(t, "example.com.", dns.TypeA)
	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	m := unpackAnswer(t, ans)
	assertRcode(t, m, dns.RcodeSuccess)
	assertHasARecord(t, m, "192.0.2.53")
}

// newNoRADNSServer starts an in-process UDP DNS server that answers with a
// valid A record but explicitly clears RecursionAvailable (RA=0). This mimics
// real upstreams (e.g. some resolvers reached over UDP/53) that return a full
// recursive answer yet advertise RA=0. It is the fixture for the RA-bit
// regression test below.
func newNoRADNSServer(t *testing.T) string {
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
		resp.RecursionAvailable = false // <-- the poison: valid answer, RA=0
		if len(req.Question) > 0 {
			q := req.Question[0]
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
				A:   net.ParseIP("192.0.2.77"),
			})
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

// TestResolve_UpstreamSetsRA is the regression test for the curl --doh-url
// "Could not resolve host" failure. Some upstreams return a perfectly good
// recursive answer but with the RA bit clear; a DoH server must advertise
// RA=1 on the response it hands to the client (RFC 8484 §4.1 — the server
// acts as a recursive resolver). Without RA=1, DoH clients (curl, and others)
// treat the response as a non-recursive referral and refuse to use it. This
// test pins the behavior: even when the upstream says RA=0, our response must
// carry RA=1.
func TestResolve_UpstreamSetsRA(t *testing.T) {
	addr := newNoRADNSServer(t)
	r := testResolver(t, nil, []string{addr})

	raw := mustBuildQuery(t, "example.com.", dns.TypeA)
	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	m := unpackAnswer(t, ans)
	assertRcode(t, m, dns.RcodeSuccess)
	assertHasARecord(t, m, "192.0.2.77")
	if !m.RecursionAvailable {
		t.Errorf("RecursionAvailable = false, want true (DoH server must advertise RA even when upstream clears it)")
	}
}

// newRecordingDNSServer starts an in-process UDP DNS server that records the
// RecursionDesired bit of the last query it received into *sawRD, then answers
// with a plain A record. It is the fixture for the RD-forcing regression test.
func newRecordingDNSServer(t *testing.T, sawRD *bool) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	addr := pc.LocalAddr().String()
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, req *dns.Msg) {
		*sawRD = req.RecursionDesired
		resp := new(dns.Msg)
		resp.SetReply(req)
		if len(req.Question) > 0 {
			q := req.Question[0]
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
				A:   net.ParseIP("192.0.2.88"),
			})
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

// TestResolve_UpstreamForcesRD is the regression test for forwarding RD=0.
// Because we advertise RA=1 (we are a recursive resolver, RFC 8484 §4.1), we
// must also request recursion from the upstream by setting RD=1 on the
// forwarded query — even when the client sent RD=0. Forwarding RD=0 verbatim
// makes a recursive upstream return a referral instead of resolving. This test
// builds an explicit RD=0 query and asserts the upstream saw RD=1.
func TestResolve_UpstreamForcesRD(t *testing.T) {
	var sawRD bool
	addr := newRecordingDNSServer(t, &sawRD)
	r := testResolver(t, nil, []string{addr})

	// Build a query with RD explicitly cleared (unlike SetQuestion, which sets it).
	q := new(dns.Msg)
	q.Id = 0x4242
	q.RecursionDesired = false
	q.Question = append(q.Question, dns.Question{
		Name:  "example.com.",
		Qtype: dns.TypeA, Qclass: dns.ClassINET,
	})
	raw, err := q.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}

	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	m := unpackAnswer(t, ans)
	assertRcode(t, m, dns.RcodeSuccess)
	assertHasARecord(t, m, "192.0.2.88")
	if !sawRD {
		t.Errorf("upstream received RD=0; want RD=1 (resolver must request recursion even when client clears it)")
	}
}

// newBloatedDNSServer starts an in-process UDP DNS server that answers an A
// query with a "bloated" Answer section: the CNAME chain and terminal A records
// the client wants, PLUS unrelated NS-glue A records and a stray AAAA record —
// the exact shape some recursive upstreams (e.g. 223.5.5.5) return. Strict DoH
// clients reject this whole response as "Unexpected TYPE".
func newBloatedDNSServer(t *testing.T) string {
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
		resp.RecursionAvailable = false // upstream also clears RA; resolver must re-set it
		if len(req.Question) > 0 {
			qn := req.Question[0].Name
			resp.Answer = append(resp.Answer,
				&dns.CNAME{Hdr: dns.RR_Header{Name: qn, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 0}, Target: "target.example."},
				// Terminal A records the client actually needs.
				&dns.A{Hdr: dns.RR_Header{Name: "target.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0}, A: net.ParseIP("192.0.2.111")},
				// Unrelated NS-glue A records crammed into the Answer section.
				&dns.A{Hdr: dns.RR_Header{Name: "ns1.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0}, A: net.ParseIP("192.0.2.200")},
				// A stray AAAA: the record type that triggers "Unexpected TYPE" for an A query.
				&dns.AAAA{Hdr: dns.RR_Header{Name: "ns1.example.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 0}, AAAA: net.ParseIP("2001:db8::1")},
			)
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

// TestResolve_UpstreamSanitizesAnswer is the regression test for the curl
// --doh-url "Unexpected TYPE" / "Could not resolve host" failure. When an
// upstream returns a bloated Answer section (CNAME + terminal records + NS-glue
// + a mismatched-type RR), the resolver must trim it down to the CNAME/DNAME
// chain and records of the requested type, so strict DoH clients accept the
// response.
func TestResolve_UpstreamSanitizesAnswer(t *testing.T) {
	addr := newBloatedDNSServer(t)
	r := testResolver(t, nil, []string{addr})

	raw := mustBuildQuery(t, "www.example.", dns.TypeA)
	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	m := unpackAnswer(t, ans)
	assertRcode(t, m, dns.RcodeSuccess)

	// The terminal A must survive.
	assertHasARecord(t, m, "192.0.2.111")
	// The stray AAAA must be gone (its presence trips strict DoH clients).
	for _, rr := range m.Answer {
		if _, ok := rr.(*dns.AAAA); ok {
			t.Errorf("Answer still contains an AAAA record after sanitization: %v", rr)
		}
	}
	// The NS-glue A (owner ns1.example., not on the resolution chain) must be
	// gone — it is a stale NS-glue A, not the requested type for this name.
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok && a.A.String() == "192.0.2.200" {
			t.Errorf("Answer still contains NS-glue A 192.0.2.200 after sanitization: %v", rr)
		}
	}
	// The CNAME must survive (the chain is needed to interpret the A records).
	hasCNAME := false
	for _, rr := range m.Answer {
		if _, ok := rr.(*dns.CNAME); ok {
			hasCNAME = true
		}
	}
	if !hasCNAME {
		t.Errorf("Answer lost the CNAME during sanitization; got %d RRs: %v", len(m.Answer), m.Answer)
	}
}

// --- construction tests --------------------------------------------------

func TestNew_EmptyUpstream(t *testing.T) {
	_, err := New(Options{Static: map[string][]net.IP{"x.": {net.ParseIP("10.0.0.1")}}})
	if err == nil || !strings.Contains(err.Error(), "Upstream must not be empty") {
		t.Errorf("err = %v, want non-empty Upstream requirement", err)
	}
}

func TestNew_BadHostPort(t *testing.T) {
	_, err := New(Options{Upstream: []UpstreamSpec{{Protocol: UpstreamUDP, Address: "no-port"}}})
	if err == nil || !strings.Contains(err.Error(), "host:port") {
		t.Errorf("err = %v, want host:port validation", err)
	}
}

// TestNew_DoHEmptyURL verifies that a DoH upstream spec with an empty URL is
// rejected at construction (mirrors how UDP validates Address).
func TestNew_DoHEmptyURL(t *testing.T) {
	_, err := New(Options{Upstream: []UpstreamSpec{{Protocol: UpstreamDoH, URL: ""}}})
	if err == nil {
		t.Fatalf("New with empty DoH URL: want error, got nil")
	}
	if !strings.Contains(err.Error(), "missing url") {
		t.Errorf("err = %v, want substring \"missing url\"", err)
	}
}

func TestNew_WildcardWithOnlyAsterisk(t *testing.T) {
	// "*." alone is not a valid wildcard suffix; it must be treated as a
	// literal exact-match key. We don't reject it; we store it as-is in the
	// static map (it simply won't match anything useful). The construction
	// should still succeed.
	r, err := New(Options{
		Static:   map[string][]net.IP{"*.": {net.ParseIP("10.0.0.1")}},
		Upstream: []UpstreamSpec{{Protocol: UpstreamUDP, Address: "1.1.1.1:53"}},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// "*." is not a wildcard pattern (no suffix), so it lives in static.
	if _, ok := r.static["*."]; !ok {
		t.Errorf("expected *. to be stored as an exact key, got static=%v wildcards=%v", r.static, r.wildcards)
	}
}

func TestFromConfig_BridgesConfig(t *testing.T) {
	cfg := &config.Config{
		Static: map[string][]config.StaticIP{
			"gw.local.": {
				{Raw: "10.0.0.1", IP: net.ParseIP("10.0.0.1")},
				{Raw: "fd00::1", IP: net.ParseIP("fd00::1")},
			},
			"*.svc.cluster.local.": {
				{Raw: "10.0.0.10", IP: net.ParseIP("10.0.0.10")},
			},
		},
		Upstream: []config.Upstream{
			{Protocol: config.ProtocolUDP, Address: "1.1.1.1:53"},
			{Protocol: config.ProtocolUDP, Address: "8.8.8.8:53"},
		},
	}
	r, err := FromConfig(cfg, 0)
	if err != nil {
		t.Fatalf("FromConfig: %v", err)
	}
	// Default timeout applies.
	if r.opts.Timeout != DefaultTimeout {
		t.Errorf("Timeout = %v, want DefaultTimeout %v", r.opts.Timeout, DefaultTimeout)
	}
	if len(r.opts.Upstream) != 2 {
		t.Errorf("Upstream len = %d, want 2", len(r.opts.Upstream))
	}
	// Static map carried over (exact).
	if ips := r.static["gw.local."]; len(ips) != 2 {
		t.Errorf("static gw.local. = %d IPs, want 2", len(ips))
	}
	// Wildcard registered.
	if len(r.wildcards) != 1 || r.wildcards[0].suffix != "svc.cluster.local." {
		t.Errorf("wildcards = %+v, want suffix svc.cluster.local.", r.wildcards)
	}

	// End-to-end: A query for the static name returns the configured IP and
	// never touches the network.
	raw := mustBuildQuery(t, "gw.local.", dns.TypeA)
	m := unpackAnswer(t, mustResolve(t, r, raw))
	assertHasARecord(t, m, "10.0.0.1")
}

func TestFromConfig_NilConfig(t *testing.T) {
	if _, err := FromConfig(nil, 0); err == nil {
		t.Error("FromConfig(nil) should error")
	}
}

// --- FromProfile tests ---------------------------------------------------

// TestFromProfile_BridgesProfile builds a config.Profile directly (one static
// entry + a wildcard + two UDP upstreams), calls FromProfile, and asserts the
// resolver resolves the static name and proxies a non-static name. It mirrors
// the assertions in TestFromConfig_BridgesConfig but exercises the per-profile
// construction path that Phase 4 will use.
func TestFromProfile_BridgesProfile(t *testing.T) {
	p := config.Profile{
		Static: map[string][]config.StaticIP{
			"gw.local.": {
				{Raw: "10.0.0.1", IP: net.ParseIP("10.0.0.1")},
				{Raw: "fd00::1", IP: net.ParseIP("fd00::1")},
			},
			"*.svc.cluster.local.": {
				{Raw: "10.0.0.10", IP: net.ParseIP("10.0.0.10")},
			},
		},
		Upstream: []config.Upstream{
			{Protocol: config.ProtocolUDP, Address: "1.1.1.1:53"},
			{Protocol: config.ProtocolUDP, Address: "8.8.8.8:53"},
		},
	}
	r, err := FromProfile(p)
	if err != nil {
		t.Fatalf("FromProfile: %v", err)
	}
	if len(r.opts.Upstream) != 2 {
		t.Errorf("Upstream len = %d, want 2", len(r.opts.Upstream))
	}
	if ips := r.static["gw.local."]; len(ips) != 2 {
		t.Errorf("static gw.local. = %d IPs, want 2", len(ips))
	}
	if len(r.wildcards) != 1 || r.wildcards[0].suffix != "svc.cluster.local." {
		t.Errorf("wildcards = %+v, want suffix svc.cluster.local.", r.wildcards)
	}

	// End-to-end: A query for the static name returns the configured IP and
	// never touches the network.
	raw := mustBuildQuery(t, "gw.local.", dns.TypeA)
	m := unpackAnswer(t, mustResolve(t, r, raw))
	assertHasARecord(t, m, "10.0.0.1")
}

// TestFromProfile_TimeoutFromProfile asserts that a profile's UpstreamTimeout
// is honored when it is non-zero. The resolver stores the effective timeout in
// opts.Timeout after the DefaultTimeout normalization in New.
func TestFromProfile_TimeoutFromProfile(t *testing.T) {
	p := config.Profile{
		Upstream: []config.Upstream{
			{Protocol: config.ProtocolUDP, Address: "1.1.1.1:53"},
		},
		UpstreamTimeout: 250 * time.Millisecond,
	}
	r, err := FromProfile(p)
	if err != nil {
		t.Fatalf("FromProfile: %v", err)
	}
	if r.opts.Timeout != 250*time.Millisecond {
		t.Errorf("Timeout = %v, want 250ms", r.opts.Timeout)
	}
}

// TestFromProfile_ZeroTimeoutDefaults asserts that a zero UpstreamTimeout
// selects DefaultTimeout inside New, matching FromConfig's behavior for
// FromConfig(cfg, 0).
func TestFromProfile_ZeroTimeoutDefaults(t *testing.T) {
	p := config.Profile{
		Upstream: []config.Upstream{
			{Protocol: config.ProtocolUDP, Address: "1.1.1.1:53"},
		},
		UpstreamTimeout: 0,
	}
	r, err := FromProfile(p)
	if err != nil {
		t.Fatalf("FromProfile: %v", err)
	}
	if r.opts.Timeout != DefaultTimeout {
		t.Errorf("Timeout = %v, want DefaultTimeout %v", r.opts.Timeout, DefaultTimeout)
	}
}

// TestFromProfile_NilStaticOK asserts that a profile with no static entries
// (Static == nil) still builds a working resolver — a profile may omit static.
func TestFromProfile_NilStaticOK(t *testing.T) {
	p := config.Profile{
		Static: nil,
		Upstream: []config.Upstream{
			{Protocol: config.ProtocolUDP, Address: "1.1.1.1:53"},
		},
	}
	r, err := FromProfile(p)
	if err != nil {
		t.Fatalf("FromProfile: %v", err)
	}
	if len(r.static) != 0 {
		t.Errorf("static = %d entries, want 0", len(r.static))
	}
	if len(r.wildcards) != 0 {
		t.Errorf("wildcards = %d entries, want 0", len(r.wildcards))
	}
}

// TestFromProfile_BadUpstream asserts that a profile whose only upstream has an
// empty address is rejected. New already enforces this for UDP specs; FromProfile
// surfaces the error unchanged.
func TestFromProfile_BadUpstream(t *testing.T) {
	p := config.Profile{
		Upstream: []config.Upstream{
			{Protocol: config.ProtocolUDP, Address: ""},
		},
	}
	_, err := FromProfile(p)
	if err == nil || !strings.Contains(err.Error(), "missing address") {
		t.Errorf("err = %v, want substring \"missing address\"", err)
	}
}

// --- round-trip / bit-copy tests -----------------------------------------

// TestResolve_StaticPreservesQueryBits verifies that the synthesized response
// echoes Id, Opcode, and RD bit from the query, and sets RA.
func TestResolve_StaticPreservesQueryBits(t *testing.T) {
	r := testResolver(t, map[string][]net.IP{
		"gw.local.": {net.ParseIP("10.0.0.1")},
	}, []string{"1.1.1.1:53"})

	q := new(dns.Msg)
	q.SetQuestion("gw.local.", dns.TypeA)
	q.Id = 0xBEEF
	q.RecursionDesired = true
	raw, err := q.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	m := unpackAnswer(t, mustResolve(t, r, raw))

	if m.Id != 0xBEEF {
		t.Errorf("Id = %#x, want BEEF", m.Id)
	}
	if m.Opcode != q.Opcode {
		t.Errorf("Opcode = %d, want %d", m.Opcode, q.Opcode)
	}
	if !m.RecursionDesired {
		t.Errorf("RecursionDesired = false, want true")
	}
	if !m.RecursionAvailable {
		t.Errorf("RecursionAvailable = false, want true")
	}
	if !m.Authoritative {
		t.Errorf("Authoritative = false, want true for static")
	}
}

// TestResolve_UpstreamPreservesId verifies the proxied answer carries the
// query Id back so the client can match request/response.
func TestResolve_UpstreamPreservesId(t *testing.T) {
	srv := newFakeDNSServer(t, dns.TypeA)
	r := testResolver(t, nil, []string{srv.addr})

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.Id = 0x1234
	raw, _ := q.Pack()
	m := unpackAnswer(t, mustResolve(t, r, raw))
	if m.Id != 0x1234 {
		t.Errorf("Id = %#x, want 1234", m.Id)
	}
}

// --- DoH upstream tests --------------------------------------------------
//
// These tests exercise the dohUpstream transport added in Phase 3. They use an
// in-process httptest TLS server speaking RFC 8484 (POST application/dns-
// message) so the resolver's HTTP/2 + TLS path runs end-to-end without hitting
// the network.
//
// The test seam is the package-internal newDoHClient(spec, *tls.Config): tests
// pass a non-nil tls.Config so the DoH transport trusts the test server's
// self-signed cert (or, for the pin/bootstrap tests where the URL host is not
// 127.0.0.1, InsecureSkipVerify). Production code passes nil and the real
// verification path runs unchanged.

// dohHandler is an http.Handler that speaks RFC 8484. It unpacks the request
// body with miekg/dns, hands the query to fn to build a reply, and writes the
// packed reply back with the right Content-Type.
type dohHandler struct {
	fn func(req *dns.Msg) (*dns.Msg, error)
}

func (h dohHandler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body := make([]byte, req.ContentLength)
	if _, err := req.Body.Read(body); err != nil && err.Error() != "EOF" {
		http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
		return
	}
	q := new(dns.Msg)
	if err := q.Unpack(body); err != nil {
		http.Error(w, "unpack: "+err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := h.fn(q)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	packed, err := resp.Pack()
	if err != nil {
		http.Error(w, "pack: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Write(packed)
}

// newDoHTestServer starts an httptest TLS server that answers any query with a
// canned A record (192.0.2.53). It returns the server and an *tls.Config that
// trusts the server's self-signed cert (so the DoH client can dial it).
func newDoHTestServer(t *testing.T, fn func(req *dns.Msg) (*dns.Msg, error)) (*httptest.Server, *tls.Config) {
	t.Helper()
	srv := httptest.NewTLSServer(dohHandler{fn: fn})
	t.Cleanup(srv.Close)
	// Build a tls.Config that trusts the test server's cert via RootCAs.
	pool := x509.NewCertPool()
	for _, cert := range srv.TLS.Certificates {
		if len(cert.Certificate) > 0 {
			// Parse the first cert in the chain; if parsing fails, the pool
			// just won't add it and the test will surface a TLS error rather
			// than a confusing silent failure.
			if c, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
				pool.AddCert(c)
			}
		}
	}
	tlsCfg := &tls.Config{RootCAs: pool}
	return srv, tlsCfg
}

// cannedDoHAHandler returns a handler that replies to any A query with the
// given canned IPv4 address (192.0.2.x), echoing the question.
func cannedDoHAHandler(cannedIP string) func(*dns.Msg) (*dns.Msg, error) {
	return func(req *dns.Msg) (*dns.Msg, error) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.RecursionAvailable = true
		if len(req.Question) > 0 {
			qn := req.Question[0].Name
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: qn, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
				A:   net.ParseIP(cannedIP),
			})
		}
		return resp, nil
	}
}

// dohResolverWithClient builds a Resolver whose first upstream is a dohUpstream
// pointing at srvURL, using tlsCfg for the transport's TLS config (the test
// seam). Additional udp upstream addresses may be supplied for failover tests.
func dohResolverWithClient(t *testing.T, srvURL string, tlsCfg *tls.Config, spec UpstreamSpec, udpAddrs ...string) *Resolver {
	t.Helper()
	// Bypass New so we can inject a test tls.Config into the transport the way
	// New does in production (New passes nil for the tls.Config, but everything
	// else — timeout normalization, static indexing — we apply here manually).
	r := &Resolver{
		opts:   Options{Timeout: 500 * time.Millisecond},
		static: map[string][]net.IP{},
	}
	spec.URL = srvURL
	r.upstreams = append(r.upstreams, &dohUpstream{
		url:     srvURL,
		timeout: r.opts.Timeout,
		client:  newDoHClient(spec, tlsCfg),
	})
	for _, addr := range udpAddrs {
		r.upstreams = append(r.upstreams, &udpUpstream{
			addr:   addr,
			client: &dns.Client{Net: "udp", Timeout: r.opts.Timeout},
		})
	}
	return r
}

// TestResolve_DoHRoundTrip verifies a DoH upstream returns the canned A record
// through Resolve. The DoH test server listens on 127.0.0.1, so its URL needs
// no DNS resolution (system-resolver mode is exercised but the host is already
// a literal IP).
func TestResolve_DoHRoundTrip(t *testing.T) {
	srv, tlsCfg := newDoHTestServer(t, cannedDoHAHandler("192.0.2.53"))
	r := dohResolverWithClient(t, srv.URL, tlsCfg, UpstreamSpec{Protocol: UpstreamDoH})

	raw := mustBuildQuery(t, "example.com.", dns.TypeA)
	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	m := unpackAnswer(t, ans)
	assertRcode(t, m, dns.RcodeSuccess)
	assertHasARecord(t, m, "192.0.2.53")
}

// TestResolve_DoHSanitizesAnswer verifies sanitizeAnswer runs on DoH responses
// too, not just UDP. The test server returns a bloated answer (CNAME + terminal
// A + stray AAAA + NS-glue A) and the resolver must strip the stray and glue
// records.
func TestResolve_DoHSanitizesAnswer(t *testing.T) {
	srv, tlsCfg := newDoHTestServer(t, func(req *dns.Msg) (*dns.Msg, error) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.RecursionAvailable = false
		if len(req.Question) > 0 {
			qn := req.Question[0].Name
			resp.Answer = append(resp.Answer,
				&dns.CNAME{Hdr: dns.RR_Header{Name: qn, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 0}, Target: "target.example."},
				&dns.A{Hdr: dns.RR_Header{Name: "target.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0}, A: net.ParseIP("192.0.2.111")},
				&dns.A{Hdr: dns.RR_Header{Name: "ns1.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0}, A: net.ParseIP("192.0.2.200")},
				&dns.AAAA{Hdr: dns.RR_Header{Name: "ns1.example.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 0}, AAAA: net.ParseIP("2001:db8::1")},
			)
		}
		return resp, nil
	})
	r := dohResolverWithClient(t, srv.URL, tlsCfg, UpstreamSpec{Protocol: UpstreamDoH})

	raw := mustBuildQuery(t, "www.example.", dns.TypeA)
	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	m := unpackAnswer(t, ans)
	assertRcode(t, m, dns.RcodeSuccess)
	assertHasARecord(t, m, "192.0.2.111")
	for _, rr := range m.Answer {
		if _, ok := rr.(*dns.AAAA); ok {
			t.Errorf("Answer still contains an AAAA record after sanitization: %v", rr)
		}
	}
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok && a.A.String() == "192.0.2.200" {
			t.Errorf("Answer still contains NS-glue A 192.0.2.200 after sanitization: %v", rr)
		}
	}
}

// TestResolve_DoHIPPinned proves the host-pin mode bypasses DNS resolution of
// the URL host entirely. The URL host is "doh.invalid.invalid" (a reserved TLD
// that won't resolve), but the spec pins IP to 127.0.0.1 (the loopback where
// the test TLS server listens). The request must still succeed because the pin
// dialer ignores the URL host and dials the pinned IP directly. TLS
// verification is relaxed for this test (InsecureSkipVerify) since the focus is
// the dial behavior, not cert validation.
func TestResolve_DoHIPPinned(t *testing.T) {
	srv, _ := newDoHTestServer(t, cannedDoHAHandler("192.0.2.53"))
	// Replace the URL's host with an unresolvable name; the pin must route to
	// 127.0.0.1 regardless. srv.URL is https://127.0.0.1:<port>/.
	badHostURL := strings.Replace(srv.URL, "://127.0.0.1:", "://doh.invalid.invalid:", 1)
	t.Logf("pinned URL: %s (real server at %s)", badHostURL, srv.URL)
	// InsecureSkipVerify so TLS doesn't reject the cert for the .invalid host
	// — we are testing the DIAL layer, not cert hostname checking.
	tlsCfg := &tls.Config{InsecureSkipVerify: true}
	spec := UpstreamSpec{
		Protocol: UpstreamDoH,
		IP:       []net.IP{net.ParseIP("127.0.0.1")},
	}
	r := dohResolverWithClient(t, badHostURL, tlsCfg, spec)

	raw := mustBuildQuery(t, "example.com.", dns.TypeA)
	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	m := unpackAnswer(t, ans)
	assertRcode(t, m, dns.RcodeSuccess)
	assertHasARecord(t, m, "192.0.2.53")
}

// TestResolve_DoHBootstrap proves the bootstrap mode resolves the DoH URL host
// via the configured bootstrap DNS servers (UDP/53) instead of the system
// resolver. The URL host is an unresolvable name ("doh.local.test") that a
// local fake DNS server resolves to 127.0.0.1, where the DoH test server
// listens. Without the bootstrap, the URL host would never resolve and the
// request would fail.
func TestResolve_DoHBootstrap(t *testing.T) {
	srv, _ := newDoHTestServer(t, cannedDoHAHandler("192.0.2.53"))

	// Fake UDP DNS server that answers any A query with 127.0.0.1 (so the
	// bootstrap resolver routes the dial to our test server on loopback). The
	// stock newFakeDNSServer returns 192.0.2.53, which is not where the test
	// DoH server listens, so we use a dedicated fixture.
	bsAddr := newLoopbackDNSServer(t)
	const dohHost = "doh.local.test"
	dohURL := strings.Replace(srv.URL, "://127.0.0.1:", "://"+dohHost+":", 1)
	t.Logf("bootstrap URL: %s (fake DNS at %s, real server at %s)", dohURL, bsAddr, srv.URL)

	tlsCfg := &tls.Config{InsecureSkipVerify: true}
	spec := UpstreamSpec{
		Protocol:  UpstreamDoH,
		Bootstrap: []string{bsAddr},
	}
	r := dohResolverWithClient(t, dohURL, tlsCfg, spec)

	raw := mustBuildQuery(t, "example.com.", dns.TypeA)
	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	m := unpackAnswer(t, ans)
	assertRcode(t, m, dns.RcodeSuccess)
	assertHasARecord(t, m, "192.0.2.53")
}

// newLoopbackDNSServer starts an in-process UDP DNS server that answers every
// A query with 127.0.0.1. It is the bootstrap fixture for the DoH bootstrap
// test: the bootstrap resolver queries it for the DoH URL host and gets a
// loopback address, routing the dial to where the test TLS server listens.
func newLoopbackDNSServer(t *testing.T) string {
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
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0},
					A:   net.ParseIP("127.0.0.1"),
				})
			case dns.TypeAAAA:
				// No v6 for loopback here; NODATA-style empty AAAA answer so a
				// dual-stack lookup falls back to the A record.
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

// TestResolve_DoHFailoverToUDP verifies the rotation loop treats a dead DoH
// upstream as a transport failure and rotates to a working UDP upstream. The
// DoH URL points at a closed port on loopback, so the TLS dial fails fast and
// the resolver falls through to the UDP server.
func TestResolve_DoHFailoverToUDP(t *testing.T) {
	udpSrv := newFakeDNSServer(t, dns.TypeA)
	// Dead DoH: 127.0.0.1:1 is a closed port; the TLS dial will fail fast.
	deadDoH := "https://127.0.0.1:1/dns-query"
	tlsCfg := &tls.Config{InsecureSkipVerify: true}
	r := dohResolverWithClient(t, deadDoH, tlsCfg, UpstreamSpec{Protocol: UpstreamDoH}, udpSrv.addr)

	raw := mustBuildQuery(t, "example.com.", dns.TypeA)
	ans, err := r.Resolve(context.Background(), raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	m := unpackAnswer(t, ans)
	assertRcode(t, m, dns.RcodeSuccess)
	assertHasARecord(t, m, "192.0.2.53")
}
