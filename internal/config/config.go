// Package config loads, defaults, and validates the decert-doh YAML configuration.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// validProfileName matches a DNS-label-like profile name: lowercase letters,
// digits, and internal hyphens; 1-63 chars; must not start or end with a
// hyphen. Single-char names (e.g. "a") are allowed. Compiled once at package
// load; validated against in validateProfileName.
var validProfileName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// DecryptMethod selects how TLS key material is decrypted at load time.
type DecryptMethod string

const (
	// DecryptAuto lets the server pick a strategy based on the cert source.
	DecryptAuto DecryptMethod = "auto"
	// DecryptNone treats the key material as plaintext.
	DecryptNone DecryptMethod = "none"
	// DecryptPfxPrompt prompts the operator on the terminal for a PFX password.
	DecryptPfxPrompt DecryptMethod = "pfx-prompt"
	// DecryptExternal shells out to an external command to decrypt key material.
	DecryptExternal DecryptMethod = "external"
)

// Valid reports whether d is one of the recognized decrypt methods.
func (d DecryptMethod) Valid() bool {
	switch d {
	case DecryptAuto, DecryptNone, DecryptPfxPrompt, DecryptExternal:
		return true
	}
	return false
}

// UnmarshalYAML maps the YAML scalar to a DecryptMethod.
func (d *DecryptMethod) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	*d = DecryptMethod(s)
	return nil
}

// Listen is the bind address and port for the HTTPS listener.
type Listen struct {
	Address string `yaml:"address"`
	Port    int    `yaml:"port"`
}

// TLS holds the certificate source and decryption strategy.
// Either PfxFile (Option B) or both CertFile+KeyFile (Option A) must be set,
// never a mix and never neither.
type TLS struct {
	CertFile string        `yaml:"certFile"`
	KeyFile  string        `yaml:"keyFile"`
	PfxFile  string        `yaml:"pfxFile"`
	Decrypt  DecryptMethod `yaml:"decrypt"`
}

// ExternalDecrypt configures the optional out-of-process decryptor invoked as
// "command <filepath>".
type ExternalDecrypt struct {
	Command []string      `yaml:"command"`
	Timeout time.Duration `yaml:"timeout"`
}

// Decrypt groups external-decryptor settings.
type Decrypt struct {
	External ExternalDecrypt `yaml:"external"`
}

// StaticIP keeps both the raw textual IP and its parsed form so later phases
// can emit responses without re-parsing.
type StaticIP struct {
	Raw string
	IP  net.IP
}

// UnmarshalYAML parses a static entry's IP literal, rejecting malformed values.
func (s *StaticIP) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return err
	}
	ip := net.ParseIP(raw)
	if ip == nil {
		return fmt.Errorf("static: invalid IP %q", raw)
	}
	s.Raw = raw
	s.IP = ip
	return nil
}

// Protocol selects the transport for an upstream resolver.
type Protocol string

const (
	// ProtocolUDP is plain DNS over UDP.
	ProtocolUDP Protocol = "udp"
	// ProtocolDoH is DNS-over-HTTPS (RFC 8484).
	ProtocolDoH Protocol = "doh"
)

// Valid reports whether p is one of the recognized upstream protocols.
func (p Protocol) Valid() bool {
	switch p {
	case ProtocolUDP, ProtocolDoH:
		return true
	}
	return false
}

// UpstreamIP keeps both the raw textual IP and its parsed form so the resolver
// can pin a DoH upstream's host without re-parsing.
type UpstreamIP struct {
	Raw string
	IP  net.IP
}

// UnmarshalYAML parses an upstream IP literal, rejecting malformed values.
func (u *UpstreamIP) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return err
	}
	ip := net.ParseIP(raw)
	if ip == nil {
		return fmt.Errorf("upstream ip: invalid IP %q", raw)
	}
	u.Raw = raw
	u.IP = ip
	return nil
}

// Upstream describes a single resolver. UDP entries use Address; DoH entries use
// URL (and optionally IP or Bootstrap).
type Upstream struct {
	Protocol  Protocol     `yaml:"protocol"`  // required: udp | doh
	Address   string       `yaml:"address"`   // udp: host:port
	URL       string       `yaml:"url"`       // doh: https URL
	IP        []UpstreamIP `yaml:"ip"`        // doh: pin host IPs (skip DNS resolution entirely)
	Bootstrap []string     `yaml:"bootstrap"` // doh: host:port list to resolve the URL host
}

// Profile is one resolution policy. Named profiles live under cfg.Profiles;
// the default profile's fields live directly on Config (top-level).
type Profile struct {
	Static          map[string][]StaticIP `yaml:"static"`
	Upstream        []Upstream            `yaml:"upstream"`
	UpstreamTimeout time.Duration         `yaml:"upstreamTimeout"`
	Debug           bool                  `yaml:"debug"`
}

// Config is the fully-resolved application configuration.
type Config struct {
	Listen Listen `yaml:"listen"`
	TLS    TLS    `yaml:"tls"`
	// Decrypt holds the external-decryptor settings (always present; the
	// External.Timeout default is applied in applyDefaults).
	Decrypt Decrypt `yaml:"decrypt"`

	// Default-profile content (= today's top-level fields). Required: every
	// config has a default profile served at /dns-query.
	Static          map[string][]StaticIP `yaml:"static"`
	Upstream        []Upstream            `yaml:"upstream"`
	UpstreamTimeout time.Duration         `yaml:"upstreamTimeout"`
	// Debug enables a per-request debug log (source/destination IP, queried
	// name, record type) written to stderr. Off by default; set `debug: true`
	// to enable.
	Debug bool `yaml:"debug"`

	// Profiles holds the named profiles, each served at /<name>/dns-query.
	// Optional; NEVER contains "default" (the default profile is the top-level
	// config above).
	Profiles map[string]Profile `yaml:"profiles"`
}

// DefaultProfile assembles the top-level fields into a Profile so the
// consumer (Build) can treat default and named profiles uniformly.
func (c *Config) DefaultProfile() Profile {
	return Profile{
		Static:          c.Static,
		Upstream:        c.Upstream,
		UpstreamTimeout: c.UpstreamTimeout,
		Debug:           c.Debug,
	}
}

// Load reads the YAML file at path, applies defaults, and validates the result.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}

	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}

	applyDefaults(&c)
	if err := validate(&c); err != nil {
		return nil, err
	}
	return &c, nil
}

// applyDefaults fills in zero-valued fields with their documented defaults.
func applyDefaults(c *Config) {
	if c.Listen.Address == "" {
		c.Listen.Address = "0.0.0.0"
	}
	if c.Listen.Port == 0 {
		c.Listen.Port = 5353
	}
	if c.TLS.Decrypt == "" {
		c.TLS.Decrypt = DecryptAuto
	}
	if c.Decrypt.External.Timeout == 0 {
		c.Decrypt.External.Timeout = 10 * time.Second
	}
}

// validate enforces all cross-field and value-level rules.
func validate(c *Config) error {
	if err := validateTLS(c.TLS); err != nil {
		return err
	}
	if !c.TLS.Decrypt.Valid() {
		return fmt.Errorf("tls.decrypt: %q is not a valid decrypt method", c.TLS.Decrypt)
	}
	if c.TLS.Decrypt == DecryptExternal && len(c.Decrypt.External.Command) == 0 {
		return errors.New("decrypt.external.command: must be set when tls.decrypt is \"external\"")
	}
	// Default-profile upstream (the top-level field). "upstream" is the label
	// so existing error substrings ("upstream: must not be empty", ...) hold.
	if err := validateUpstream("upstream", c.Upstream); err != nil {
		return err
	}
	// Named profiles. "default" is reserved (its content is the top-level
	// config above); each name must match the profile-name regex and must not
	// collide with the reserved DoH path segment "dns-query".
	for name, p := range c.Profiles {
		if name == "default" {
			return fmt.Errorf("profiles: %q is reserved (default profile is configured at the top level)", name)
		}
		if err := validateProfileName(name); err != nil {
			return err
		}
		if err := validateUpstream(fmt.Sprintf("profiles.%s", name), p.Upstream); err != nil {
			return err
		}
	}
	return nil
}

// validateProfileName checks that name is a valid profile path segment: it
// must match the DNS-label-like regex validProfileName and must not contain
// the reserved substring "dns-query" (case-insensitive), which collides with
// the default-profile DoH endpoint.
func validateProfileName(name string) error {
	if !validProfileName.MatchString(name) {
		return fmt.Errorf("profiles: %q is not a valid profile name (must match %s)", name, validProfileName.String())
	}
	if strings.Contains(strings.ToLower(name), "dns-query") {
		return fmt.Errorf("profiles: %q must not contain \"dns-query\"", name)
	}
	return nil
}

// validateTLS checks the cert-source exclusivity rules.
func validateTLS(t TLS) error {
	hasPfx := t.PfxFile != ""
	hasCert := t.CertFile != ""
	hasKey := t.KeyFile != ""

	if hasPfx && (hasCert || hasKey) {
		return errors.New("tls: pfxFile is mutually exclusive with certFile/keyFile")
	}
	if hasPfx {
		return nil // Option B.
	}
	if !hasCert && !hasKey {
		return errors.New("tls: must specify either pfxFile or certFile+keyFile")
	}
	if hasCert != hasKey {
		return errors.New("tls: certFile and keyFile must both be set")
	}
	return nil // Option A complete.
}

// validateUpstream ensures the resolver list is non-empty and each entry is
// well-formed for its protocol. DoH URL default paths are rewritten in place.
// label is the error-message prefix identifying which profile the upstream
// belongs to ("upstream" for the default profile, "profiles.<name>" for a
// named one).
func validateUpstream(label string, upstream []Upstream) error {
	if len(upstream) == 0 {
		return fmt.Errorf("%s: must not be empty", label)
	}
	for i := range upstream {
		u := &upstream[i]
		if !u.Protocol.Valid() {
			return fmt.Errorf("%s[%d]: protocol %q is not valid (want %q or %q)", label, i, u.Protocol, ProtocolUDP, ProtocolDoH)
		}
		switch u.Protocol {
		case ProtocolUDP:
			if err := validateHostPort(label, u.Address, i); err != nil {
				return err
			}
			// Fail closed on fields that don't belong to a UDP entry.
			if u.URL != "" || len(u.IP) != 0 || len(u.Bootstrap) != 0 {
				return fmt.Errorf("%s[%d]: udp entries must set only address (url/ip/bootstrap not allowed)", label, i)
			}
		case ProtocolDoH:
			if u.Address != "" {
				return fmt.Errorf("%s[%d]: doh entries must not set address (use url)", label, i)
			}
			if u.URL == "" {
				return fmt.Errorf("%s[%d]: doh entries require url", label, i)
			}
			parsed, err := url.Parse(u.URL)
			if err != nil {
				return fmt.Errorf("%s[%d]: doh url %q: %w", label, i, u.URL, err)
			}
			if !strings.EqualFold(parsed.Scheme, "https") {
				return fmt.Errorf("%s[%d]: doh url %q must use https scheme", label, i, u.URL)
			}
			if parsed.Host == "" {
				return fmt.Errorf("%s[%d]: doh url %q missing host", label, i, u.URL)
			}
			// Apply the default DoH path. An empty path or "/" becomes "/dns-query".
			if parsed.Path == "" || parsed.Path == "/" {
				parsed.Path = "/dns-query"
				u.URL = parsed.String()
			}
			// IP and Bootstrap are mutually exclusive.
			if len(u.IP) != 0 && len(u.Bootstrap) != 0 {
				return fmt.Errorf("%s[%d]: doh ip and bootstrap are mutually exclusive", label, i)
			}
			for _, b := range u.Bootstrap {
				if err := validateHostPort(label, b, i); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// validateHostPort checks that addr is a non-empty host:port pair, reporting
// "host:port" in the error so callers can match it. label is the upstream-list
// prefix ("upstream" or "profiles.<name>").
func validateHostPort(label, addr string, i int) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%s[%d]: %q is not a valid host:port: %w", label, i, addr, err)
	}
	if host == "" {
		return fmt.Errorf("%s[%d]: %q missing host:port", label, i, addr)
	}
	if port == "" {
		return fmt.Errorf("%s[%d]: %q missing host:port", label, i, addr)
	}
	return nil
}

// ListenAddr returns the net.JoinHostPort form of the bind address.
func (c *Config) ListenAddr() string {
	return net.JoinHostPort(c.Listen.Address, fmt.Sprintf("%d", c.Listen.Port))
}

// ExternalCommand returns the external decryptor argv, or nil when unset.
func (c *Config) ExternalCommand() []string {
	return c.Decrypt.External.Command
}

// ExternalTimeout returns the external decryptor timeout (always non-zero after
// Load applies the default).
func (c *Config) ExternalTimeout() time.Duration {
	return c.Decrypt.External.Timeout
}
