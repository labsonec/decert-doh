package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeConfig writes content to a temp file and returns its path.
func writeConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

// validBase is a minimal Option A config that should pass validation.
const validBase = `
listen:
  address: "127.0.0.1"
  port: 443
tls:
  certFile: "./certs/fullchain.pem"
  keyFile: "./certs/privkey.pem"
  decrypt: none
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
static:
  "gw.local.":
    - 10.0.0.1
`

func TestLoad_Defaults(t *testing.T) {
	// Omit listen and decrypt so defaults apply; keep a valid cert source.
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
`
	cfg, err := Load(writeConfig(t, c))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Listen.Address != "0.0.0.0" {
		t.Errorf("Listen.Address = %q, want 0.0.0.0", cfg.Listen.Address)
	}
	if cfg.Listen.Port != 5353 {
		t.Errorf("Listen.Port = %d, want 5353", cfg.Listen.Port)
	}
	if cfg.TLS.Decrypt != DecryptAuto {
		t.Errorf("TLS.Decrypt = %q, want %q", cfg.TLS.Decrypt, DecryptAuto)
	}
	if cfg.ExternalTimeout() != 10*time.Second {
		t.Errorf("ExternalTimeout = %v, want 10s", cfg.ExternalTimeout())
	}
}

func TestLoad_DecryptAutoIsDefault(t *testing.T) {
	cfg, err := Load(writeConfig(t, validBase))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.TLS.Decrypt != DecryptNone {
		t.Errorf("TLS.Decrypt = %q, want none", cfg.TLS.Decrypt)
	}
	if !cfg.TLS.Decrypt.Valid() {
		t.Errorf("DecryptNone not Valid")
	}
}

func TestLoad_FullRoundTrip(t *testing.T) {
	const c = `
listen:
  address: "0.0.0.0"
  port: 5353
tls:
  certFile: "./certs/fullchain.pem"
  keyFile: "./certs/privkey.pem"
  decrypt: external
decrypt:
  external:
    command: ["/opt/secrets/decryptor"]
    timeout: 15s
static:
  "gw.local.":
    - 10.0.0.1
  "*.svc.cluster.local.":
    - 10.0.0.10
    - "fd00::10"
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
  - protocol: udp
    address: "8.8.8.8:53"
`
	cfg, err := Load(writeConfig(t, c))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ListenAddr() != "0.0.0.0:5353" {
		t.Errorf("ListenAddr = %q, want 0.0.0.0:5353", cfg.ListenAddr())
	}
	if cfg.TLS.CertFile != "./certs/fullchain.pem" {
		t.Errorf("CertFile = %q", cfg.TLS.CertFile)
	}
	if cfg.TLS.Decrypt != DecryptExternal {
		t.Errorf("Decrypt = %q, want external", cfg.TLS.Decrypt)
	}
	if len(cfg.ExternalCommand()) != 1 || cfg.ExternalCommand()[0] != "/opt/secrets/decryptor" {
		t.Errorf("ExternalCommand = %v", cfg.ExternalCommand())
	}
	if cfg.ExternalTimeout() != 15*time.Second {
		t.Errorf("ExternalTimeout = %v, want 15s", cfg.ExternalTimeout())
	}
	if len(cfg.Static["*.svc.cluster.local."]) != 2 {
		t.Errorf("static wildcard entries = %d, want 2", len(cfg.Static["*.svc.cluster.local."]))
	}
	if got := cfg.Static["gw.local."][0]; got.Raw != "10.0.0.1" || got.IP == nil || got.IP.String() != "10.0.0.1" {
		t.Errorf("static gw.local.[0] = %+v", got)
	}
	if len(cfg.Upstream) != 2 {
		t.Errorf("Upstream len = %d, want 2", len(cfg.Upstream))
	}
	if cfg.Upstream[0].Protocol != ProtocolUDP {
		t.Errorf("Upstream[0].Protocol = %q, want %q", cfg.Upstream[0].Protocol, ProtocolUDP)
	}
	if cfg.Upstream[0].Address != "1.1.1.1:53" {
		t.Errorf("Upstream[0].Address = %q, want 1.1.1.1:53", cfg.Upstream[0].Address)
	}
}

func TestLoad_PfxRoundTrip(t *testing.T) {
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: pfx-prompt
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
`
	cfg, err := Load(writeConfig(t, c))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.TLS.PfxFile != "./certs/server.pfx" {
		t.Errorf("PfxFile = %q", cfg.TLS.PfxFile)
	}
	if cfg.TLS.Decrypt != DecryptPfxPrompt {
		t.Errorf("Decrypt = %q, want pfx-prompt", cfg.TLS.Decrypt)
	}
}

func TestLoad_MissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestValidate_NoCertSource(t *testing.T) {
	const c = `
tls:
  decrypt: none
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
`
	_, err := Load(writeConfig(t, c))
	if err == nil || !strings.Contains(err.Error(), "must specify either pfxFile or certFile+keyFile") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidate_HalfCertPair(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"cert only", `
tls:
  certFile: "./certs/fullchain.pem"
  decrypt: none
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
`},
		{"key only", `
tls:
  keyFile: "./certs/privkey.pem"
  decrypt: none
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeConfig(t, tc.body))
			if err == nil || !strings.Contains(err.Error(), "certFile and keyFile must both be set") {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestValidate_BothCertSources(t *testing.T) {
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  certFile: "./certs/fullchain.pem"
  keyFile: "./certs/privkey.pem"
  decrypt: none
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
`
	_, err := Load(writeConfig(t, c))
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidate_BadDecryptValue(t *testing.T) {
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: bogus
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
`
	_, err := Load(writeConfig(t, c))
	if err == nil || !strings.Contains(err.Error(), "not a valid decrypt method") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidate_ExternalNeedsCommand(t *testing.T) {
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: external
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
`
	_, err := Load(writeConfig(t, c))
	if err == nil || !strings.Contains(err.Error(), "decrypt.external.command") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidate_EmptyUpstream(t *testing.T) {
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: none
upstream: []
`
	_, err := Load(writeConfig(t, c))
	if err == nil || !strings.Contains(err.Error(), "upstream: must not be empty") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidate_BadHostPort(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"missing port", `
tls: {pfxFile: "./certs/server.pfx", decrypt: none}
upstream:
  - protocol: udp
    address: "1.1.1.1"
`, "host:port"},
		{"bare host no port", `
tls: {pfxFile: "./certs/server.pfx", decrypt: none}
upstream:
  - protocol: udp
    address: "localhost"
`, "host:port"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeConfig(t, tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestValidate_BadStaticIP(t *testing.T) {
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: none
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
static:
  "bad.local.":
    - "not-an-ip"
`
	_, err := Load(writeConfig(t, c))
	if err == nil || !strings.Contains(err.Error(), "invalid IP") {
		t.Fatalf("err = %v", err)
	}
}

func TestDecryptMethod_Valid(t *testing.T) {
	for _, d := range []DecryptMethod{DecryptAuto, DecryptNone, DecryptPfxPrompt, DecryptExternal} {
		if !d.Valid() {
			t.Errorf("%q should be Valid", d)
		}
	}
	for _, d := range []DecryptMethod{"", "bogus", "AUTO"} {
		if d.Valid() {
			t.Errorf("%q should not be Valid", d)
		}
	}
}

func TestProtocol_Valid(t *testing.T) {
	for _, p := range []Protocol{ProtocolUDP, ProtocolDoH} {
		if !p.Valid() {
			t.Errorf("%q should be Valid", p)
		}
	}
	for _, p := range []Protocol{"", "tcp", "UDP"} {
		if p.Valid() {
			t.Errorf("%q should not be Valid", p)
		}
	}
}

func TestValidate_DoHURLParses(t *testing.T) {
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: none
upstream:
  - protocol: doh
    url: "https://dns.google/dns-query"
`
	cfg, err := Load(writeConfig(t, c))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Upstream[0].Protocol != ProtocolDoH {
		t.Errorf("Protocol = %q, want %q", cfg.Upstream[0].Protocol, ProtocolDoH)
	}
	if cfg.Upstream[0].URL != "https://dns.google/dns-query" {
		t.Errorf("URL = %q, want https://dns.google/dns-query", cfg.Upstream[0].URL)
	}
}

func TestValidate_DoHDefaultPath(t *testing.T) {
	cases := []struct {
		name string
		url  string
	}{
		{"no path", "https://dns.google"},
		{"root path", "https://dns.google/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: none
upstream:
  - protocol: doh
    url: "` + tc.url + `"
`
			cfg, err := Load(writeConfig(t, body))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.Upstream[0].URL != "https://dns.google/dns-query" {
				t.Errorf("URL = %q, want https://dns.google/dns-query", cfg.Upstream[0].URL)
			}
		})
	}
}

func TestValidate_DoHRejectsHTTP(t *testing.T) {
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: none
upstream:
  - protocol: doh
    url: "http://dns.google/dns-query"
`
	_, err := Load(writeConfig(t, c))
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidate_DoHIPAndBootstrapMutuallyExclusive(t *testing.T) {
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: none
upstream:
  - protocol: doh
    url: "https://dns.google/dns-query"
    ip: ["8.8.8.8"]
    bootstrap: ["8.8.8.8:53"]
`
	_, err := Load(writeConfig(t, c))
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidate_UDPRejectsURLField(t *testing.T) {
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: none
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
    url: "https://x/dns-query"
`
	_, err := Load(writeConfig(t, c))
	if err == nil {
		t.Fatalf("expected error for udp entry with url field, got nil")
	}
}

func TestValidate_DoHRejectsAddress(t *testing.T) {
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: none
upstream:
  - protocol: doh
    url: "https://dns.google/dns-query"
    address: "1.1.1.1:53"
`
	_, err := Load(writeConfig(t, c))
	if err == nil {
		t.Fatalf("expected error for doh entry with address field, got nil")
	}
}

func TestValidate_DoHBadBootstrap(t *testing.T) {
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: none
upstream:
  - protocol: doh
    url: "https://dns.google/dns-query"
    bootstrap: ["not-host-port"]
`
	_, err := Load(writeConfig(t, c))
	if err == nil || !strings.Contains(err.Error(), "host:port") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidate_DoHBadIP(t *testing.T) {
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: none
upstream:
  - protocol: doh
    url: "https://dns.google/dns-query"
    ip: ["not-an-ip"]
`
	_, err := Load(writeConfig(t, c))
	if err == nil || !strings.Contains(err.Error(), "invalid IP") {
		t.Fatalf("err = %v", err)
	}
}

func TestDebug_ParsesTrue(t *testing.T) {
	const c = `
debug: true
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: none
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
`
	cfg, err := Load(writeConfig(t, c))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Debug != true {
		t.Errorf("Debug = %v, want true", cfg.Debug)
	}

	// Default must be false when the field is omitted.
	cfgDefault, err := Load(writeConfig(t, validBase))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfgDefault.Debug != false {
		t.Errorf("Debug = %v, want false when omitted", cfgDefault.Debug)
	}
}

func TestValidate_ProfilesNamed(t *testing.T) {
	// A named profile is parsed and survives validation alongside the default
	// upstream. The named profile keeps its own upstream list.
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: none
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
profiles:
  work:
    upstream:
      - protocol: udp
        address: "9.9.9.9:53"
`
	cfg, err := Load(writeConfig(t, c))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	p, ok := cfg.Profiles["work"]
	if !ok {
		t.Fatalf("Profiles[work] missing")
	}
	if len(p.Upstream) != 1 {
		t.Fatalf("Profiles[work].Upstream len = %d, want 1", len(p.Upstream))
	}
	if p.Upstream[0].Address != "9.9.9.9:53" {
		t.Errorf("Profiles[work].Upstream[0].Address = %q, want 9.9.9.9:53", p.Upstream[0].Address)
	}
	// DefaultProfile assembles the top-level fields.
	d := cfg.DefaultProfile()
	if len(d.Upstream) != 1 || d.Upstream[0].Address != "1.1.1.1:53" {
		t.Errorf("DefaultProfile().Upstream = %+v, want [1.1.1.1:53]", d.Upstream)
	}
}

func TestValidate_ProfilesDefaultRejected(t *testing.T) {
	// "default" is reserved: the default profile lives at the top level.
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: none
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
profiles:
  default:
    upstream:
      - protocol: udp
        address: "9.9.9.9:53"
`
	_, err := Load(writeConfig(t, c))
	if err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidate_ProfileNameBad(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		// Uppercase letters and spaces are not in the regex alphabet.
		{"uppercase", `
tls: {pfxFile: "./certs/server.pfx", decrypt: none}
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
profiles:
  Work:
    upstream:
      - protocol: udp
        address: "9.9.9.9:53"
`},
		// Names containing "dns-query" collide with the default endpoint.
		{"contains dns-query", `
tls: {pfxFile: "./certs/server.pfx", decrypt: none}
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
profiles:
  "foo.dns-query.bar":
    upstream:
      - protocol: udp
        address: "9.9.9.9:53"
`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeConfig(t, tc.body))
			if err == nil {
				t.Fatalf("expected error for bad profile name, got nil")
			}
		})
	}
}

func TestValidate_ProfileEmptyUpstream(t *testing.T) {
	// A named profile with no upstreams is rejected; the message identifies
	// the profile via the "profiles." prefix.
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: none
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
profiles:
  work:
    upstream: []
`
	_, err := Load(writeConfig(t, c))
	if err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("err = %v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "profiles.work") {
		t.Fatalf("err = %v (want profiles.work prefix)", err)
	}
}

func TestValidate_DefaultUpstreamTimeoutRoundTrip(t *testing.T) {
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: none
upstreamTimeout: 3s
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
`
	cfg, err := Load(writeConfig(t, c))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.UpstreamTimeout != 3*time.Second {
		t.Errorf("UpstreamTimeout = %v, want 3s", cfg.UpstreamTimeout)
	}
	// DefaultProfile propagates it.
	if d := cfg.DefaultProfile(); d.UpstreamTimeout != 3*time.Second {
		t.Errorf("DefaultProfile().UpstreamTimeout = %v, want 3s", d.UpstreamTimeout)
	}
}

func TestValidate_ProfileUpstreamTimeoutRoundTrip(t *testing.T) {
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: none
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
profiles:
  cloudflare:
    upstream:
      - protocol: udp
        address: "1.0.0.1:53"
    upstreamTimeout: 4s
`
	cfg, err := Load(writeConfig(t, c))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	p := cfg.Profiles["cloudflare"]
	if p.UpstreamTimeout != 4*time.Second {
		t.Errorf("Profiles[cloudflare].UpstreamTimeout = %v, want 4s", p.UpstreamTimeout)
	}
}

func TestValidate_ProfileUntouchStatic(t *testing.T) {
	const c = `
tls:
  pfxFile: "./certs/server.pfx"
  decrypt: none
upstream:
  - protocol: udp
    address: "1.1.1.1:53"
static:
  "example.com":
    - 192.168.100.1
profiles:
  work:
    upstream:
      - protocol: udp
        address: "1.0.0.1:53"
    upstreamTimeout: 4s
`
	cfg, err := Load(writeConfig(t, c))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	p := cfg.Profiles["work"]
	if p.Static != nil {
		t.Errorf("Profiles[work].Static = %v, want nil", p.Static)
	}
}
