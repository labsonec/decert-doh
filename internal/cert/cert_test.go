package cert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"decert-doh/internal/config"
)

// ---------------------------------------------------------------------------
// Fixture generation helpers
// ---------------------------------------------------------------------------

// testCA generates a self-signed CA certificate+key. Returns the cert, its
// private key, and the PEM encoding of the cert.
func testCA(t *testing.T, name string, parent *x509.Certificate, parentKey interface{}) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	if parent == nil {
		parent = tmpl
		parentKey = key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("x509.CreateCertificate (CA): %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate (CA): %v", err)
	}
	return cert, key
}

// testLeaf generates a leaf certificate signed by parent/parentKey, with the
// given SAN DNS names. Returns the leaf cert and its private key.
func testLeaf(t *testing.T, name string, sans []string, parent *x509.Certificate, parentKey interface{}) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     sans,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("x509.CreateCertificate (leaf): %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate (leaf): %v", err)
	}
	return cert, key
}

// pemBlock encodes a DER cert as a PEM CERTIFICATE block.
func pemCert(t *testing.T, der []byte) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// pemPKCS8Key encodes a private key as a PEM PRIVATE KEY (PKCS8) block.
func pemPKCS8Key(t *testing.T, key interface{}) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// writeFile writes data to path with 0600 perms.
func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// chainWithIntermediates builds a cert+intermediate PEM bundle (leaf first).
func chainWithIntermediates(leaf, intermediate *x509.Certificate) []byte {
	var buf bytes.Buffer
	_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: intermediate.Raw})
	return buf.Bytes()
}

// makeChainCA returns a CA + a leaf signed by it with the given SANs, plus the
// leaf's private key.
func makeChainCA(t *testing.T, leafCN string, sans []string) (ca, leaf *x509.Certificate, leafKey *ecdsa.PrivateKey) {
	t.Helper()
	ca, caKey := testCA(t, "Test Root CA", nil, nil)
	leaf, leafKey = testLeaf(t, leafCN, sans, ca, caKey)
	return ca, leaf, leafKey
}

// verifyLeafAndKey asserts that tlsCert's leaf has the expected CN/SAN and
// that its private key matches the leaf's public key.
func verifyLeafAndKey(t *testing.T, tlsCert *tls.Certificate, wantCN string, wantSAN string, wantKey *ecdsa.PrivateKey) {
	t.Helper()
	if tlsCert == nil {
		t.Fatal("tlsCert is nil")
	}
	if tlsCert.Leaf == nil {
		t.Fatal("tlsCert.Leaf is nil")
	}
	if tlsCert.Leaf.Subject.CommonName != wantCN {
		t.Errorf("leaf CN = %q, want %q", tlsCert.Leaf.Subject.CommonName, wantCN)
	}
	found := false
	for _, san := range tlsCert.Leaf.DNSNames {
		if san == wantSAN {
			found = true
		}
	}
	if !found {
		t.Errorf("leaf SANs = %v, want to contain %q", tlsCert.Leaf.DNSNames, wantSAN)
	}
	// Public key match.
	ecPub, ok := tlsCert.Leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("leaf public key type = %T, want *ecdsa.PublicKey", tlsCert.Leaf.PublicKey)
	}
	if wantKey != nil && !ecPub.Equal(&wantKey.PublicKey) {
		t.Errorf("leaf public key does not match expected key")
	}
	// Private key matches public key: the private key's embedded public key
	// must equal the leaf's public key.
	ecPriv, ok := tlsCert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("private key type = %T, want *ecdsa.PrivateKey", tlsCert.PrivateKey)
	}
	if !(&ecPriv.PublicKey).Equal(ecPub) {
		t.Errorf("private key does not correspond to leaf public key")
	}
}

// ---------------------------------------------------------------------------
// "none" strategy
// ---------------------------------------------------------------------------

func TestLoadTLS_None(t *testing.T) {
	ca, leaf, leafKey := makeChainCA(t, "doh.example.com", []string{"doh.example.com"})

	dir := t.TempDir()
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")
	writeFile(t, certPath, chainWithIntermediates(leaf, ca))
	writeFile(t, keyPath, pemPKCS8Key(t, leafKey))

	cfg := &config.Config{
		TLS: config.TLS{
			CertFile: certPath,
			KeyFile:  keyPath,
			Decrypt:  config.DecryptNone,
		},
	}

	tlsCert, err := LoadTLS(cfg)
	if err != nil {
		t.Fatalf("LoadTLS: %v", err)
	}
	verifyLeafAndKey(t, tlsCert, "doh.example.com", "doh.example.com", leafKey)

	// The chain should contain both leaf and intermediate.
	parsed, err := x509.ParseCertificates(tlsCert.Certificate[0])
	if err != nil || len(parsed) != 1 || parsed[0].Subject.CommonName != "doh.example.com" {
		t.Errorf("Certificate[0] is not the leaf: %v", parsed)
	}
	parsed, _ = x509.ParseCertificates(tlsCert.Certificate[1])
	if len(parsed) != 1 || parsed[0].Subject.CommonName != "Test Root CA" {
		t.Errorf("Certificate[1] is not the intermediate: %v", parsed)
	}
}

func TestLoadTLS_None_MissingCert(t *testing.T) {
	_, _, leafKey := makeChainCA(t, "x.example", []string{"x.example"})
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "key.pem"), pemPKCS8Key(t, leafKey))

	cfg := &config.Config{
		TLS: config.TLS{
			CertFile: filepath.Join(dir, "missing.pem"),
			KeyFile:  filepath.Join(dir, "key.pem"),
			Decrypt:  config.DecryptNone,
		},
	}
	if _, err := LoadTLS(cfg); err == nil {
		t.Fatal("expected error for missing cert file")
	}
}

// ---------------------------------------------------------------------------
// "pfx-prompt" strategy (passphrase injected via seam)
// ---------------------------------------------------------------------------

func TestLoadTLS_PfxPrompt(t *testing.T) {
	ca, leaf, leafKey := makeChainCA(t, "pfx.example.com", []string{"pfx.example.com"})

	const pass = "correct horse battery staple"
	pfxData, err := pkcs12.Modern2023.Encode(leafKey, leaf, []*x509.Certificate{ca}, pass)
	if err != nil {
		t.Fatalf("pkcs12 encode: %v", err)
	}
	dir := t.TempDir()
	pfxPath := filepath.Join(dir, "server.pfx")
	writeFile(t, pfxPath, pfxData)

	// Inject the passphrase via the seam — no terminal involved.
	orig := readPassphrase
	readPassphrase = func() ([]byte, error) { return []byte(pass), nil }
	t.Cleanup(func() { readPassphrase = orig })

	cfg := &config.Config{
		TLS: config.TLS{
			PfxFile: pfxPath,
			Decrypt: config.DecryptPfxPrompt,
		},
	}

	tlsCert, err := LoadTLS(cfg)
	if err != nil {
		t.Fatalf("LoadTLS: %v", err)
	}
	verifyLeafAndKey(t, tlsCert, "pfx.example.com", "pfx.example.com", leafKey)

	// Chain order: leaf first, then CA.
	if len(tlsCert.Certificate) != 2 {
		t.Errorf("chain len = %d, want 2", len(tlsCert.Certificate))
	}
}

func TestLoadTLS_PfxPrompt_WrongPassphrase(t *testing.T) {
	ca, leaf, leafKey := makeChainCA(t, "pfx2.example.com", []string{"pfx2.example.com"})
	pfxData, err := pkcs12.Modern2023.Encode(leafKey, leaf, []*x509.Certificate{ca}, "the-real-pass")
	if err != nil {
		t.Fatalf("pkcs12 encode: %v", err)
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "s.pfx"), pfxData)

	orig := readPassphrase
	readPassphrase = func() ([]byte, error) { return []byte("wrong-pass"), nil }
	t.Cleanup(func() { readPassphrase = orig })

	cfg := &config.Config{
		TLS: config.TLS{
			PfxFile: filepath.Join(dir, "s.pfx"),
			Decrypt: config.DecryptPfxPrompt,
		},
	}
	if _, err := LoadTLS(cfg); err == nil {
		t.Fatal("expected error for wrong passphrase")
	}
}

func TestLoadTLS_PfxPrompt_PassphraseReadError(t *testing.T) {
	ca, leaf, leafKey := makeChainCA(t, "pfx3.example.com", []string{"pfx3.example.com"})
	pfxData, err := pkcs12.Legacy.Encode(leafKey, leaf, []*x509.Certificate{ca}, "pass")
	if err != nil {
		t.Fatalf("pkcs12 encode: %v", err)
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "s.pfx"), pfxData)

	orig := readPassphrase
	readPassphrase = func() ([]byte, error) { return nil, errors.New("simulated terminal failure") }
	t.Cleanup(func() { readPassphrase = orig })

	cfg := &config.Config{
		TLS: config.TLS{
			PfxFile: filepath.Join(dir, "s.pfx"),
			Decrypt: config.DecryptPfxPrompt,
		},
	}
	if _, err := LoadTLS(cfg); err == nil || !strings.Contains(err.Error(), "read passphrase") {
		t.Fatalf("err = %v, want read passphrase error", err)
	}
}

// ---------------------------------------------------------------------------
// "auto" strategy
// ---------------------------------------------------------------------------

func TestLoadTLS_Auto_PfxExtension(t *testing.T) {
	_, leaf, leafKey := makeChainCA(t, "auto-pfx.example.com", []string{"auto-pfx.example.com"})

	const pass = "auto-pass"
	pfxData, err := pkcs12.Modern2023.Encode(leafKey, leaf, nil, pass)
	if err != nil {
		t.Fatalf("pkcs12 encode: %v", err)
	}
	dir := t.TempDir()
	// .PFX uppercase to check case-insensitivity.
	pfxPath := filepath.Join(dir, "server.PFX")
	writeFile(t, pfxPath, pfxData)

	orig := readPassphrase
	readPassphrase = func() ([]byte, error) { return []byte(pass), nil }
	t.Cleanup(func() { readPassphrase = orig })

	cfg := &config.Config{TLS: config.TLS{PfxFile: pfxPath}} // Decrypt defaults to auto
	if cfg.TLS.Decrypt != "" {
		t.Fatalf("precondition: Decrypt should be empty/zero, got %q", cfg.TLS.Decrypt)
	}

	tlsCert, err := LoadTLS(cfg)
	if err != nil {
		t.Fatalf("LoadTLS (auto pfx): %v", err)
	}
	verifyLeafAndKey(t, tlsCert, "auto-pfx.example.com", "auto-pfx.example.com", leafKey)
}

func TestLoadTLS_Auto_PemExtension(t *testing.T) {
	_, leaf, leafKey := makeChainCA(t, "auto-pem.example.com", []string{"auto-pem.example.com"})

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "cert.pem"), pemCert(t, leaf.Raw))
	writeFile(t, filepath.Join(dir, "key.pem"), pemPKCS8Key(t, leafKey))

	cfg := &config.Config{TLS: config.TLS{
		CertFile: filepath.Join(dir, "cert.pem"),
		KeyFile:  filepath.Join(dir, "key.pem"),
		// Decrypt left as "" which auto resolves to none for .pem
	}}
	if cfg.TLS.Decrypt != "" {
		t.Fatalf("precondition: Decrypt should be zero, got %q", cfg.TLS.Decrypt)
	}
	tlsCert, err := LoadTLS(cfg)
	if err != nil {
		t.Fatalf("LoadTLS (auto pem): %v", err)
	}
	verifyLeafAndKey(t, tlsCert, "auto-pem.example.com", "auto-pem.example.com", leafKey)
}

func TestLoadTLS_AutoP12Extension(t *testing.T) {
	_, leaf, leafKey := makeChainCA(t, "p12.example.com", []string{"p12.example.com"})
	const pass = "p12-pass"
	pfxData, err := pkcs12.Modern2023.Encode(leafKey, leaf, nil, pass)
	if err != nil {
		t.Fatalf("pkcs12 encode: %v", err)
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "bundle.p12"), pfxData)

	orig := readPassphrase
	readPassphrase = func() ([]byte, error) { return []byte(pass), nil }
	t.Cleanup(func() { readPassphrase = orig })

	cfg := &config.Config{TLS: config.TLS{PfxFile: filepath.Join(dir, "bundle.p12")}}
	tlsCert, err := LoadTLS(cfg)
	if err != nil {
		t.Fatalf("LoadTLS (auto p12): %v", err)
	}
	verifyLeafAndKey(t, tlsCert, "p12.example.com", "p12.example.com", leafKey)
}

// ---------------------------------------------------------------------------
// "external" strategy — real exec.Cmd with a compiled helper binary
// ---------------------------------------------------------------------------

// externalHelperSrc is the source of the test decryptor binary. Its behavior
// is selected by the EXTTOOL_MODE environment variable:
//   - "decrypt": read the file named by argv[1] and copy its bytes to stdout
//     (the fixtures are pre-decrypted PEM or passwordless PFX). Also writes
//     the argv it received to a sidecar file named <argv[1]>.argv so tests
//     can assert no secret was passed on the command line.
//   - "sleep":  sleeps 30s then exits 0 (used for timeout tests).
//   - "fail":   writes partial junk to stdout then exits 3 (fail-closed test).
const externalHelperSrc = `package main

import (
	"io"
	"os"
	"strings"
	"time"
)

func main() {
	mode := os.Getenv("EXTTOOL_MODE")
	arg := ""
	if len(os.Args) > 1 {
		arg = os.Args[1]
	}

	// Always record the full argv we received to a sidecar file next to the
	// target so tests can verify ONLY a filepath was passed (no secrets).
	if arg != "" {
		_ = os.WriteFile(arg+".argv", []byte(strings.Join(os.Args, "\x00")), 0o600)
	}

	switch mode {
	case "sleep":
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "fail":
		// Write partial junk then exit non-zero.
		_, _ = io.WriteString(os.Stdout, "PARTIAL-JUNK")
		os.Exit(3)
	default: // "decrypt" or unset
		f, err := os.Open(arg)
		if err != nil {
			os.Exit(2)
		}
		defer f.Close()
		_, _ = io.Copy(os.Stdout, f)
	}
}
`

// buildHelperBinary compiles externalHelperSrc into a temp executable and
// returns its path. The binary is shared across subtests; it is cleaned up
// via t.TempDir of the calling test.
func buildHelperBinary(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "tool.go")
	if err := os.WriteFile(src, []byte(externalHelperSrc), 0o600); err != nil {
		t.Fatalf("write helper src: %v", err)
	}
	exe := filepath.Join(dir, "extool"+exeSuffix())
	build := exec.Command("go", "build", "-o", exe, src)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build helper: %v\n%s", err, out)
	}
	return exe
}

// exeSuffix returns ".exe" on Windows, "" elsewhere.
func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

// externalCfg builds a *config.Config pointing at the given files with the
// external decrypt method and the helper binary as the command.
func externalCfg(t *testing.T, helper string, timeout time.Duration, mode string, tlsCfg config.TLS) *config.Config {
	t.Helper()
	cfg := &config.Config{
		TLS: tlsCfg,
		Decrypt: config.Decrypt{
			External: config.ExternalDecrypt{
				Command: []string{helper},
				Timeout: timeout,
			},
		},
	}
	cfg.TLS.Decrypt = config.DecryptExternal
	// The mode is communicated via env, but runExternalExec sets its own
	// minimal env, so tests that need a mode set EXTTOOL_MODE on the *parent*
	// process and we thread it through via t.Setenv. runExternalExec only
	// passes PATH/SystemRoot; for mode-driven tests we instead use the
	// injectable runExternal seam with a wrapper that adds the env.
	return cfg
}

// TestLoadTLS_External_CertKey invokes the tool twice (cert, then key) and
// verifies a working keypair is produced and that argv contained only a path.
func TestLoadTLS_External_CertKey(t *testing.T) {
	helper := buildHelperBinary(t)
	_, leaf, leafKey := makeChainCA(t, "ext-ck.example.com", []string{"ext-ck.example.com"})

	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	writeFile(t, certPath, pemCert(t, leaf.Raw))
	writeFile(t, keyPath, pemPKCS8Key(t, leafKey))

	cfg := externalCfg(t, helper, 10*time.Second, "decrypt", config.TLS{
		CertFile: certPath,
		KeyFile:  keyPath,
	})
	// Use the real exec runner but with EXTTOOL_MODE=decrypt in the parent env.
	// runExternalExec uses a minimal env that strips EXTTOOL_MODE, so we wrap
	// the production runner to inject the mode into the child env.
	orig := runExternal
	runExternal = func(c *config.Config, fp string) ([]byte, error) {
		return runExternalWithEnv(c, fp, []string{"EXTTOOL_MODE=decrypt"})
	}
	t.Cleanup(func() { runExternal = orig })

	tlsCert, err := LoadTLS(cfg)
	if err != nil {
		t.Fatalf("LoadTLS: %v", err)
	}
	verifyLeafAndKey(t, tlsCert, "ext-ck.example.com", "ext-ck.example.com", leafKey)

	// Assert argv sidecar for the CERT invocation contained ONLY the filepath
	// (argv[0]=helper, argv[1]=certPath), i.e. no secret material.
	argvBytes, err := os.ReadFile(certPath + ".argv")
	if err != nil {
		t.Fatalf("read cert argv sidecar: %v", err)
	}
	parts := strings.Split(string(argvBytes), "\x00")
	if len(parts) < 2 {
		t.Fatalf("argv sidecar unexpected: %q", argvBytes)
	}
	// parts[0] = helper path, parts[1] = filepath, parts[2..] should be empty/none
	if parts[1] != certPath {
		t.Errorf("argv[1] = %q, want %q", parts[1], certPath)
	}
	for i := 2; i < len(parts); i++ {
		if parts[i] != "" {
			t.Errorf("unexpected extra argv[%d] = %q (secrets must not be on argv)", i, parts[i])
		}
	}
}

// TestLoadTLS_External_Pfx invokes the tool once for a pfx and decodes the
// returned (passwordless) blob with an empty passphrase.
func TestLoadTLS_External_Pfx(t *testing.T) {
	helper := buildHelperBinary(t)
	_, leaf, leafKey := makeChainCA(t, "ext-pfx.example.com", []string{"ext-pfx.example.com"})

	// Encode a PASSWORDLESS pfx (empty password) — this is what the tool
	// returns decrypted.
	pfxData, err := pkcs12.Passwordless.Encode(leafKey, leaf, nil, "")
	if err != nil {
		t.Fatalf("passwordless pfx encode: %v", err)
	}
	dir := t.TempDir()
	pfxPath := filepath.Join(dir, "server.pfx")
	writeFile(t, pfxPath, pfxData)

	cfg := externalCfg(t, helper, 10*time.Second, "decrypt", config.TLS{
		PfxFile: pfxPath,
	})
	orig := runExternal
	runExternal = func(c *config.Config, fp string) ([]byte, error) {
		return runExternalWithEnv(c, fp, []string{"EXTTOOL_MODE=decrypt"})
	}
	t.Cleanup(func() { runExternal = orig })

	tlsCert, err := LoadTLS(cfg)
	if err != nil {
		t.Fatalf("LoadTLS: %v", err)
	}
	verifyLeafAndKey(t, tlsCert, "ext-pfx.example.com", "ext-pfx.example.com", leafKey)
}

func TestLoadTLS_External_Timeout(t *testing.T) {
	helper := buildHelperBinary(t)
	dir := t.TempDir()
	// Need a real input file for the helper to exist; content irrelevant for sleep mode.
	writeFile(t, filepath.Join(dir, "in.pem"), []byte("x"))

	cfg := externalCfg(t, helper, 200*time.Millisecond, "sleep", config.TLS{
		CertFile: filepath.Join(dir, "in.pem"),
		KeyFile:  filepath.Join(dir, "in.pem"),
	})
	orig := runExternal
	runExternal = func(c *config.Config, fp string) ([]byte, error) {
		return runExternalWithEnv(c, fp, []string{"EXTTOOL_MODE=sleep"})
	}
	t.Cleanup(func() { runExternal = orig })

	start := time.Now()
	_, err := LoadTLS(cfg)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Errorf("err = %v, want timed out", err)
	}
	// Should return well before the helper's 30s sleep.
	if elapsed > 5*time.Second {
		t.Errorf("timeout took %v, expected ~200ms", elapsed)
	}
}

func TestLoadTLS_External_FailClosed(t *testing.T) {
	helper := buildHelperBinary(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "in.pem"), []byte("x"))

	cfg := externalCfg(t, helper, 10*time.Second, "fail", config.TLS{
		CertFile: filepath.Join(dir, "in.pem"),
		KeyFile:  filepath.Join(dir, "in.pem"),
	})
	orig := runExternal
	runExternal = func(c *config.Config, fp string) ([]byte, error) {
		return runExternalWithEnv(c, fp, []string{"EXTTOOL_MODE=fail"})
	}
	t.Cleanup(func() { runExternal = orig })

	_, err := LoadTLS(cfg)
	if err == nil {
		t.Fatal("expected error for non-zero exit, got nil")
	}
	if !strings.Contains(err.Error(), "failed") {
		t.Errorf("err = %v, want 'failed'", err)
	}
}

// TestRunExternalExec_ProductionRunner exercises the PRODUCTION runner directly
// (not the runExternalWithEnv test helper). The other external tests swap the
// runExternal seam for runExternalWithEnv so they can pass EXTTOOL_MODE into
// the child env; this test instead relies on the helper binary's DEFAULT mode
// ("decrypt", which copies the file to stdout), which is what the production
// runner sees because minimalEnv() strips EXTTOOL_MODE from the child env.
//
// This covers the security-critical production path that is otherwise at 0%
// coverage: anonymous stdout capture, filepath-only argv, minimal environment,
// and the success-path buffer copy.
func TestRunExternalExec_ProductionRunner(t *testing.T) {
	helper := buildHelperBinary(t)
	dir := t.TempDir()
	want := []byte("production-runner-decrypt-output")
	inPath := filepath.Join(dir, "secret.pem")
	writeFile(t, inPath, want)

	cfg := &config.Config{
		Decrypt: config.Decrypt{
			External: config.ExternalDecrypt{
				Command: []string{helper},
				Timeout: 10 * time.Second,
			},
		},
	}

	// Call the production runner directly — NOT through the runExternal seam,
	// so there is no env injection. The helper defaults to "decrypt" mode.
	got, err := runExternalExec(cfg, inPath)
	if err != nil {
		t.Fatalf("runExternalExec: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("runExternalExec output = %q, want %q", got, want)
	}

	// Assert argv sidecar contained only the filepath (no secrets on argv).
	argvBytes, err := os.ReadFile(inPath + ".argv")
	if err != nil {
		t.Fatalf("read argv sidecar: %v", err)
	}
	parts := strings.Split(string(argvBytes), "\x00")
	if len(parts) < 2 || parts[1] != inPath {
		t.Errorf("argv = %q, want argv[1]=%q (filepath only, no secrets)", parts, inPath)
	}
	for i := 2; i < len(parts); i++ {
		if parts[i] != "" {
			t.Errorf("unexpected extra argv[%d] = %q (secrets must not be on argv)", i, parts[i])
		}
	}
}

// TestRunExternalExec_NoCommand verifies the production runner returns an error
// when no external command is configured (defensive guard).
func TestRunExternalExec_NoCommand(t *testing.T) {
	cfg := &config.Config{
		Decrypt: config.Decrypt{
			External: config.ExternalDecrypt{
				Command: nil,
				Timeout: 10 * time.Second,
			},
		},
	}
	if _, err := runExternalExec(cfg, "whatever"); err == nil {
		t.Fatal("runExternalExec with no command should error")
	}
}

// ---------------------------------------------------------------------------
// Unit tests for internal helpers
// ---------------------------------------------------------------------------

func TestResolveMethod(t *testing.T) {
	cases := []struct {
		name string
		tls  config.TLS
		want config.DecryptMethod
	}{
		{"auto pfx", config.TLS{Decrypt: config.DecryptAuto, PfxFile: "a.pfx"}, config.DecryptPfxPrompt},
		{"auto p12", config.TLS{Decrypt: config.DecryptAuto, PfxFile: "a.P12"}, config.DecryptPfxPrompt},
		{"auto pem", config.TLS{Decrypt: config.DecryptAuto, CertFile: "a.pem", KeyFile: "k.pem"}, config.DecryptNone},
		{"empty=pfx", config.TLS{Decrypt: "", PfxFile: "a.pfx"}, config.DecryptPfxPrompt},
		{"empty=pem", config.TLS{Decrypt: "", CertFile: "a.pem", KeyFile: "k.pem"}, config.DecryptNone},
		{"explicit none", config.TLS{Decrypt: config.DecryptNone, CertFile: "a.pem", KeyFile: "k.pem"}, config.DecryptNone},
		{"explicit pfx", config.TLS{Decrypt: config.DecryptPfxPrompt, PfxFile: "a.pfx"}, config.DecryptPfxPrompt},
		{"explicit external", config.TLS{Decrypt: config.DecryptExternal, PfxFile: "a.pfx"}, config.DecryptExternal},
		// External is NEVER auto-selected even if somehow a pfx ext is used
		// with auto: it still falls to pfx-prompt detection, never external.
		{"auto never external", config.TLS{Decrypt: config.DecryptAuto, PfxFile: "a.pfx"}, config.DecryptPfxPrompt},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveMethod(tc.tls)
			if err != nil {
				t.Fatalf("resolveMethod: %v", err)
			}
			if got != tc.want {
				t.Errorf("resolveMethod(%+v) = %q, want %q", tc.tls, got, tc.want)
			}
		})
	}
}

func TestResolveMethod_Unknown(t *testing.T) {
	_, err := resolveMethod(config.TLS{Decrypt: "bogus", CertFile: "a.pem", KeyFile: "k.pem"})
	if err == nil {
		t.Fatal("expected error for unknown decrypt method")
	}
}

func TestZero(t *testing.T) {
	b := []byte{1, 2, 3, 4}
	zero(b)
	for i, v := range b {
		if v != 0 {
			t.Errorf("b[%d] = %d, want 0", i, v)
		}
	}
	// nil/empty must not panic.
	zero(nil)
	zero([]byte{})
}

func TestEncodePEMChain(t *testing.T) {
	ca, leaf, _ := makeChainCA(t, "enc.example.com", []string{"enc.example.com"})
	got := EncodePEMChain([]*x509.Certificate{leaf, ca})
	block, rest := pem.Decode(got)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("first block: %+v", block)
	}
	block2, _ := pem.Decode(rest)
	if block2 == nil {
		t.Fatalf("second block missing")
	}
	if string(block2.Bytes) != string(ca.Raw) {
		t.Error("second PEM cert is not the CA")
	}
}

func TestLoadTLS_NilConfig(t *testing.T) {
	_, err := LoadTLS(nil)
	if err == nil {
		t.Fatal("expected error for nil config")
	}
}

func TestMinimalEnv(t *testing.T) {
	env := minimalEnv()
	// Must contain PATH.
	found := false
	for _, e := range env {
		if strings.HasPrefix(e, "PATH=") {
			found = true
		}
	}
	if !found {
		t.Errorf("minimalEnv missing PATH: %v", env)
	}
	// Must NOT inherit arbitrary parent vars.
	for _, e := range env {
		if strings.HasPrefix(e, "USERSECRET=") || strings.HasPrefix(e, "TOKEN=") {
			t.Errorf("minimalEnv leaked sensitive var: %q", e)
		}
	}
}

// ---------------------------------------------------------------------------
// Key-type coverage: RSA and Ed25519 leaf keys
// ---------------------------------------------------------------------------

func TestLoadTLS_None_RSAKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "rsa.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		DNSNames:     []string{"rsa.example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsaKey.PublicKey, rsaKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	leaf, _ := x509.ParseCertificate(der)

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "cert.pem"), pemCert(t, leaf.Raw))
	// PKCS1 RSA key PEM
	writeFile(t, filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(rsaKey),
	}))

	cfg := &config.Config{TLS: config.TLS{
		CertFile: filepath.Join(dir, "cert.pem"),
		KeyFile:  filepath.Join(dir, "key.pem"),
		Decrypt:  config.DecryptNone,
	}}
	tlsCert, err := LoadTLS(cfg)
	if err != nil {
		t.Fatalf("LoadTLS: %v", err)
	}
	if _, ok := tlsCert.PrivateKey.(*rsa.PrivateKey); !ok {
		t.Errorf("private key type = %T, want *rsa.PrivateKey", tlsCert.PrivateKey)
	}
}

func TestCheckTLSPrivateKey_Types(t *testing.T) {
	rsaK, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecK, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, edK, _ := ed25519.GenerateKey(rand.Reader)

	for _, tc := range []struct {
		name string
		key  interface{}
		ok   bool
	}{
		{"rsa", rsaK, true},
		{"ecdsa", ecK, true},
		{"ed25519", edK, true},
		{"string", "not a key", false},
		{"int", 42, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkTLSPrivateKey(tc.key)
			if tc.ok && err != nil {
				t.Errorf("expected ok, got %v", err)
			}
			if !tc.ok && err == nil {
				t.Errorf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// runExternalWithEnv: production runner + a couple extra env entries (tests)
// ---------------------------------------------------------------------------

// runExternalWithEnv mirrors runExternalExec but allows tests to add a few
// environment entries (e.g. EXTTOOL_MODE) while keeping all the other
// security properties: anonymous in-memory stdout capture, timeout via
// context, fail-closed on non-zero exit, only the filepath on argv.
//
// It is the test-side escape hatch for driving the compiled helper binary's
// modes; production code calls runExternalExec directly.
func runExternalWithEnv(cfg *config.Config, filePath string, extraEnv []string) ([]byte, error) {
	argv := cfg.ExternalCommand()
	if len(argv) == 0 {
		return nil, errors.New("no external command configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.ExternalTimeout())
	defer cancel()

	args := append([]string{}, argv[1:]...)
	args = append(args, filePath)
	cmd := exec.CommandContext(ctx, argv[0], args...)

	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = nil
	cmd.Stdin = strings.NewReader("")
	cmd.Env = append(minimalEnv(), extraEnv...)

	if err := cmd.Run(); err != nil {
		zero(stdout.Bytes())
		if ctx.Err() == context.DeadlineExceeded {
			return nil, errors.New("external command timed out after " + cfg.ExternalTimeout().String())
		}
		return nil, errors.New("external command failed: " + err.Error())
	}

	out := append([]byte(nil), stdout.Bytes()...)
	zero(stdout.Bytes())
	return out, nil
}
