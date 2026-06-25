// Package cert loads the TLS certificate+key for decert-doh entirely in memory,
// decrypting as configured without ever writing decrypted material to disk.
//
// Security properties enforced by this package:
//   - Nothing decrypted is written to disk; all material stays in memory.
//   - Passphrases, decrypted key bytes, and raw PFX bytes are zeroed after use.
//   - The external decryption tool receives ONLY a file path on its argv;
//     secrets are never passed as command-line arguments (those are world
//     readable via /proc/<pid>/cmdline on Linux and WMI on Windows).
//   - The channel to the external tool uses anonymous OS pipes (stdout/stdin),
//     not named pipes, unix sockets, or TCP, so other processes cannot
//     hijack the connection.
//   - The external tool runs with a minimal environment.
//   - Non-zero exit from the external tool fails closed: partial stdout is
//     discarded and an error is returned.
//   - The external tool is bounded by the configured timeout via context.
//   - Secret material is never logged; only file paths, method names, and
//     high-level success/failure are logged.
package cert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"software.sslmate.com/src/go-pkcs12"

	"golang.org/x/term"

	"decert-doh/internal/config"
)

// readPassphrase reads a passphrase from the terminal without echo.
// It is a package-level variable so tests can substitute an in-process source
// instead of touching the real terminal. Production code uses term.ReadPassword
// against os.Stdin.
var readPassphrase = func() ([]byte, error) {
	return term.ReadPassword(int(os.Stdin.Fd()))
}

// runExternal is the execution seam for the external decryption tool.
// Production code uses the real exec.Cmd-backed runner (runExternalExec).
// Tests can substitute a fake that mimics the pipe semantics (captures only
// stdout into memory, runs in-process) to avoid compiling a helper binary.
//
// The contract of the returned values mirrors exec.Cmd:
//   - stdout is the complete bytes captured from the tool's stdout.
//   - err is non-nil if the tool could not be started, exceeded the deadline,
//     or exited non-zero (fail-closed).
var runExternal = runExternalExec

// LoadTLS loads the TLS certificate+key from cfg, decrypting in memory as
// configured. Nothing decrypted is written to disk.
//
// It dispatches to the strategy selected by cfg.TLS.Decrypt (auto/none/
// pfx-prompt/external). See the package documentation for the security
// guarantees.
func LoadTLS(cfg *config.Config) (*tls.Certificate, error) {
	if cfg == nil {
		return nil, errors.New("cert: nil config")
	}

	method, err := resolveMethod(cfg.TLS)
	if err != nil {
		return nil, err
	}

	switch method {
	case config.DecryptNone:
		return loadNone(cfg.TLS)
	case config.DecryptPfxPrompt:
		return loadPfxPrompt(cfg.TLS)
	case config.DecryptExternal:
		return loadExternal(cfg)
	default:
		return nil, fmt.Errorf("cert: unsupported decrypt method %q", method)
	}
}

// resolveMethod maps the configured Decrypt value to a concrete strategy.
// "auto" detects by file extension: .pfx/.p12 -> pfx-prompt, else none.
// "external" is never auto-selected; it must be explicitly configured.
func resolveMethod(t config.TLS) (config.DecryptMethod, error) {
	switch t.Decrypt {
	case "", config.DecryptAuto:
		// Auto-detect by file extension. external is never auto-selected.
		if isPfxPath(certSourcePath(t)) {
			return config.DecryptPfxPrompt, nil
		}
		return config.DecryptNone, nil
	case config.DecryptNone, config.DecryptPfxPrompt, config.DecryptExternal:
		return t.Decrypt, nil
	default:
		return "", fmt.Errorf("cert: unknown decrypt method %q", t.Decrypt)
	}
}

// certSourcePath returns the file used to detect pfx-ness in auto mode.
// Config validation guarantees exactly one of (pfx) or (cert+key) is set,
// so we never get here with an ambiguous source.
func certSourcePath(t config.TLS) string {
	if t.PfxFile != "" {
		return t.PfxFile
	}
	return t.CertFile
}

// isPfxPath reports whether path has a .pfx or .p12 extension (case-insensitive).
func isPfxPath(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".pfx" || ext == ".p12"
}

// loadNone reads PEM cert+key from disk and assembles a tls.Certificate.
func loadNone(t config.TLS) (*tls.Certificate, error) {
	certPEM, err := os.ReadFile(t.CertFile)
	if err != nil {
		return nil, fmt.Errorf("cert: read cert file %q: %w", t.CertFile, err)
	}
	keyPEM, err := os.ReadFile(t.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("cert: read key file %q: %w", t.KeyFile, err)
	}
	defer func() {
		zero(certPEM)
		zero(keyPEM)
	}()

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("cert: parse cert/key pair: %w", err)
	}
	return &pair, nil
}

// loadPfxPrompt reads a passphrase-protected PFX from disk, prompts the
// operator on the terminal for the passphrase (no echo), and decodes it
// in memory. The passphrase and raw PFX bytes are zeroed after use.
//
// The passphrase is obtained through the package-level readPassphrase seam,
// which defaults to term.ReadPassword(os.Stdin) in production and can be
// swapped by tests.
func loadPfxPrompt(t config.TLS) (*tls.Certificate, error) {
	pfxFile := t.PfxFile
	if pfxFile == "" {
		return nil, errors.New("cert: pfx-prompt requires pfxFile")
	}

	pfxData, err := os.ReadFile(pfxFile)
	if err != nil {
		return nil, fmt.Errorf("cert: read pfx file %q: %w", pfxFile, err)
	}
	defer zero(pfxData)

	// Prompt on stderr; read passphrase without echo via the seam.
	fmt.Fprintf(os.Stderr, "Enter passphrase for %s: ", pfxFile)
	passphrase, err := readPassphrase()
	fmt.Fprintln(os.Stderr) // newline after the blind prompt
	if err != nil {
		return nil, fmt.Errorf("cert: read passphrase: %w", err)
	}
	defer zero(passphrase)

	return decodePfx(pfxData, string(passphrase))
}

// decodePfx decodes a PFX blob in memory and assembles a *tls.Certificate
// with leaf first, then the intermediate chain.
func decodePfx(pfxData []byte, password string) (*tls.Certificate, error) {
	priv, leaf, caCerts, err := pkcs12.DecodeChain(pfxData, password)
	if err != nil {
		return nil, fmt.Errorf("cert: decode pfx: %w", err)
	}
	if leaf == nil {
		return nil, errors.New("cert: pfx contained no leaf certificate")
	}

	// pkcs12.DecodeChain returns the key as interface{}; verify it satisfies
	// crypto/tls's supported private key types.
	if err := checkTLSPrivateKey(priv); err != nil {
		return nil, err
	}

	chain := make([][]byte, 0, 1+len(caCerts))
	chain = append(chain, leaf.Raw)
	for _, c := range caCerts {
		chain = append(chain, c.Raw)
	}

	return &tls.Certificate{
		Certificate: chain,
		PrivateKey:  priv,
		Leaf:        leaf,
	}, nil
}

// checkTLSPrivateKey asserts the decoded private key is one of the concrete
// types crypto/tls can use to negotiate TLS handshakes.
func checkTLSPrivateKey(priv interface{}) error {
	switch priv.(type) {
	case *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey:
		return nil
	}
	return fmt.Errorf("cert: pfx private key type %T is not supported by crypto/tls", priv)
}

// loadExternal invokes the configured external decryption tool.
//   - cert+key configured: two invocations (one per file) yielding PEM cert
//     and PEM key on stdout.
//   - single pfx configured: one invocation yielding a decrypted PFX blob
//     on stdout (decoded locally with an empty passphrase).
func loadExternal(cfg *config.Config) (*tls.Certificate, error) {
	t := cfg.TLS

	if t.PfxFile != "" {
		// Single-pfx path: one invocation returning a passphrase-free PFX.
		out, err := runExternal(cfg, t.PfxFile)
		if err != nil {
			return nil, fmt.Errorf("cert: external decrypt of %q: %w", t.PfxFile, err)
		}
		defer zero(out)
		cert, err := decodePfx(out, "")
		if err != nil {
			return nil, fmt.Errorf("cert: decode pfx from external tool: %w", err)
		}
		return cert, nil
	}

	// Cert+key path: two invocations.
	certPEM, err := runExternal(cfg, t.CertFile)
	if err != nil {
		return nil, fmt.Errorf("cert: external decrypt of cert %q: %w", t.CertFile, err)
	}
	defer zero(certPEM)

	keyPEM, err := runExternal(cfg, t.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("cert: external decrypt of key %q: %w", t.KeyFile, err)
	}
	defer zero(keyPEM)

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("cert: parse cert/key pair from external tool: %w", err)
	}
	return &pair, nil
}

// runExternalExec is the production runner for the external decryption tool.
//
// Security:
//   - Only the filepath is appended to argv. Secrets are never on the argv.
//   - stdout is captured into an in-memory *bytes.Buffer via cmd.Stdout
//     (an anonymous in-process sink, not a named pipe/socket the world can
//     connect to).
//   - A minimal environment is used (only PATH and SystemRoot on Windows);
//     sensitive env vars from the parent are not inherited.
//   - The tool is bounded by cfg.ExternalTimeout() via context.
//   - Non-zero exit fails closed: partial stdout is discarded and an error
//     returned.
func runExternalExec(cfg *config.Config, filePath string) ([]byte, error) {
	argv := cfg.ExternalCommand()
	if len(argv) == 0 {
		return nil, errors.New("no external command configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.ExternalTimeout())
	defer cancel()

	// Append ONLY the file path. Never a passphrase or secret content.
	args := make([]string, 0, len(argv)+0)
	args = append(args, argv[1:]...)
	args = append(args, filePath)
	cmd := exec.CommandContext(ctx, argv[0], args...)

	// Capture stdout into an anonymous in-memory buffer (no named pipe / socket).
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	// Discard stderr so we don't accidentally log tool diagnostics that might
	// contain secret material echoed back by a buggy tool.
	cmd.Stderr = io.Discard
	// The tool should not need stdin, but wire it to an empty reader so it
	// cannot hang waiting on the terminal.
	cmd.Stdin = strings.NewReader("")
	// Minimal environment: PATH (and SystemRoot on Windows so crypto/SSL
	// libraries can find system roots). Do not inherit the parent's env.
	cmd.Env = minimalEnv()

	if err := cmd.Run(); err != nil {
		// Fail closed: discard any partial stdout. Do not return stdout.
		zero(stdout.Bytes())
		if ctx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("external command timed out after %s", cfg.ExternalTimeout())
		}
		return nil, fmt.Errorf("external command failed: %w", err)
	}

	// Copy out so the caller owns a stable slice; zero the buffer defensively.
	out := append([]byte(nil), stdout.Bytes()...)
	zero(stdout.Bytes())
	return out, nil
}

// minimalEnv returns a minimal, cross-platform environment for child
// processes: PATH plus the Windows-only vars needed for crypto/system roots.
func minimalEnv() []string {
	env := []string{"PATH=" + os.Getenv("PATH")}
	if sr := os.Getenv("SystemRoot"); sr != "" {
		env = append(env, "SystemRoot="+sr)
	}
	return env
}

// zero overwrites b with zeros. It is safe to call on nil or empty slices.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// EncodePEMChain encodes the certificates into a single PEM bundle (leaf first)
// suitable for the "none" / "external" test fixtures and diagnostics. It is
// exported so other phases (and tests) can build fixtures deterministically.
func EncodePEMChain(certs []*x509.Certificate) []byte {
	var buf bytes.Buffer
	for _, c := range certs {
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return buf.Bytes()
}
