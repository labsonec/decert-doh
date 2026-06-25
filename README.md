# decert-doh

A small, self-contained **DNS-over-HTTPS (DoH, [RFC 8484](https://www.rfc-editor.org/rfc/rfc8484))** server written in Go.

`decert-doh` terminates HTTPS (HTTP/2 over TLS) and answers DNS queries at
`/dns-query` (the default profile) and, optionally, at `/<profile>/dns-query`
(named profiles). It resolves a configurable set of **static hostnames** locally
and proxies everything else to one or more **upstream UDP and DoH
(DNS-over-HTTPS) resolvers** with failover. Each profile carries its own static
table, upstream list, timeout, and debug flag, so the same server can serve
different resolution policies from different URL paths. TLS key material is
loaded and — if needed — **decrypted entirely in memory**; nothing decrypted is
ever written back to disk.

## Features

- **RFC 8484 DoH server** on `/dns-query` (GET and POST), plus optional named
  profiles at `/<profile>/dns-query` — each with its own static map, upstream
  list, timeout, and debug flag.
- **HTTP/2 over TLS**, with HTTP/1.1 fallback negotiated via ALPN.
- **Static resolution**: exact hostname matches and `*.wildcard.` suffixes,
  returning synthesized A/AAAA records (case-insensitive, with proper NODATA on
  family mismatch). Exact matches beat wildcards.
- **Upstream UDP and DoH proxy** with ordered failover: each upstream can be
  plain UDP (`host:port`) or DNS-over-HTTPS (`https://...`); transport errors,
  timeouts, and upstream `SERVFAIL` all rotate to the next resolver.
- **Three certificate decryption strategies** — `none`, `pfx-prompt`, and
  `external` — plus `auto` detection by file extension. See
  [Cert decryption](#cert-decryption) below.
- **In-memory-only key material**: decrypted bytes never touch disk; secret
  buffers are zeroed after use; the external decryptor receives only a file
  path on its argv (never a passphrase).
- **Graceful shutdown** on `SIGINT` / `SIGTERM`, bounded by a shutdown timeout.
- No external state, no metrics, no caching — a focused v1.

## Build

```sh
go build ./...
```

The binary is produced by the `cmd/decert-doh` package:

```sh
go build -o decert-doh ./cmd/decert-doh      # Linux/macOS
go build -o decert-doh.exe ./cmd/decert-doh   # Windows
```

## Run

```sh
decert-doh -c config.yaml
```

The `-c` flag selects the configuration file (default `./config.yaml`).

By default the server listens on `0.0.0.0:5353`. A ready-to-edit
[`config.example.yaml`](./config.example.yaml) ships with the repo.

## Configuration

The config file is YAML. Every field is shown in
[`config.example.yaml`](./config.example.yaml); the schema:

| Field                          | Type       | Default     | Notes                                                                                  |
| ------------------------------ | ---------- | ----------- | -------------------------------------------------------------------------------------- |
| `listen.address`               | string     | `0.0.0.0`   | Bind address.                                                                          |
| `listen.port`                  | int        | `5353`      | Bind port.                                                                             |
| `debug`                        | bool       | `false`     | Enable a per-request debug log (source/destination IP, queried name, record type) to stderr for the **default** profile. Named profiles set their own `debug` under `profiles`. |
| `tls.certFile`                 | string     | —           | PEM cert chain (Option A). Mutually exclusive with `pfxFile`.                          |
| `tls.keyFile`                  | string     | —           | PEM private key (Option A). Required together with `certFile`.                         |
| `tls.pfxFile`                  | string     | —           | PKCS#12 bundle (Option B). Mutually exclusive with `certFile`/`keyFile`.               |
| `tls.decrypt`                  | string     | `auto`      | One of `auto` \| `none` \| `pfx-prompt` \| `external`. See below.                      |
| `decrypt.external.command`     | []string   | —           | Argv of the external decryptor. Required when `decrypt: external`.                     |
| `decrypt.external.timeout`     | duration   | `10s`       | Per-invocation timeout for the external decryptor.                                     |
| `static`                       | map        | `{}`        | Map of hostname (exact or `*.wildcard.`) to a list of IP literal strings.              |
| `upstream`                     | []object   | —           | Ordered list of upstream resolvers for the default profile (served at `/dns-query`). Must be non-empty. Each entry: `protocol` (`udp` \| `doh`); `address` (host:port, udp only); `url` (https URL, doh only; default path `/dns-query` applied); `ip` (optional doh host-pin list, skips DNS resolution); `bootstrap` (optional doh host:port list to resolve the URL host; mutually exclusive with `ip`). |
| `upstreamTimeout`              | duration   | `2s`        | Per-query timeout for the default profile's upstreams. Default (`2s`) applied inside the resolver when omitted or zero; no config-layer defaulting. |
| `profiles`                     | map        | `{}`        | Named profiles, each served at `/<name>/dns-query`. The default profile is the top-level `static`/`upstream`/`upstreamTimeout`/`debug` (served at `/dns-query`); do NOT add a `profiles.default` entry. Each named profile has its own `static`, `upstream` (non-empty), `upstreamTimeout`, and `debug`. Names must match `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?` (single char allowed) and must not contain the substring `dns-query`. |

**Validation rules**: exactly one of `pfxFile` **or** (`certFile` + `keyFile`)
must be set; `upstream` must be non-empty; udp entries require a valid
`address` host:port and forbid `url`/`ip`/`bootstrap`; doh entries require an
`https` `url` (default path `/dns-query` applied when omitted) and forbid
`address`; `ip` and `bootstrap` are mutually exclusive; every static IP must
parse as a valid IPv4/IPv6 literal. Profile names must match
`[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?` and must not contain the substring
`dns-query` (case-insensitive); `profiles.default` is rejected (the default
profile is configured at the top level); each named profile's `upstream` must
be non-empty.

Example (abridged; see the repo file for the full version):

```yaml
listen:
  address: "0.0.0.0"
  port: 5353

tls:
  certFile: "./certs/fullchain.pem"
  keyFile:  "./certs/privkey.pem"
  decrypt: auto        # auto | none | pfx-prompt | external

decrypt:
  external:
    command: ["/opt/secrets/decryptor"]
    timeout: 10s

static:
  "gw.local.":
    - 10.0.0.1
  "*.svc.cluster.local.":
    - 10.0.0.10

upstream:
  - protocol: udp
    address: "1.1.1.1:53"
  - protocol: udp
    address: "8.8.8.8:53"
  # DoH (DNS-over-HTTPS). Default path /dns-query is applied if the URL omits it.
  # - protocol: doh
  #   url: "https://dns.google/dns-query"
  #   # Pin the host IP to skip DNS resolution of the URL host:
  #   # ip: ["8.8.8.8"]
  #   # ...or resolve the URL host via explicit UDP resolvers (mutually exclusive with ip):
  #   # bootstrap: ["8.8.8.8:53"]
```

## Profile routing

In addition to the default endpoint `/dns-query`, `decert-doh` can serve named
profiles from `/<profile>/dns-query`. Each profile is an independent resolution
policy — its own `static` map, `upstream` list, `upstreamTimeout`, and `debug`
flag — so one server can hand out different answers for the same query depending
on which path the client targets.

- **The default profile IS the top-level config.** The top-level `static`,
  `upstream`, `upstreamTimeout`, and `debug` fields are the default profile,
  served at `/dns-query`. This keeps every existing config file valid unchanged.
- **Named profiles live under `profiles:`**, each served at
  `/<name>/dns-query`. They are optional; omit the block entirely for a
  single-policy server.
- **`profiles.default` is rejected** — the default is configured at the top
  level, so it must not also appear under `profiles`.
- **Each profile must have a non-empty `upstream`.** The default's `upstream`
  is the top-level one; each named profile carries its own.
- **Profile names** must match `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?` (a single
  character like `a` is allowed) and must **not contain the substring**
  `dns-query`. The latter rule keeps the profile segment unambiguous with the
  `/dns-query` endpoint suffix, so a path like `/dns-query/dns-query` is never a
  valid profile route.

Path matching is exact:

| Path                       | Profile used        | If unknown        |
| -------------------------- | ------------------- | ----------------- |
| `/dns-query`               | `default`           | — (always exists) |
| `/<profile>/dns-query`     | `<profile>`         | `404`             |
| anything else              | —                   | `404`             |

Example with two named profiles:

```yaml
# Default profile (top-level) — served at /dns-query.
static:
  "gw.local.":
    - 10.0.0.1
upstream:
  - protocol: udp
    address: "1.1.1.1:53"

profiles:
  work:                      # served at /work/dns-query
    static:
      "jira.corp.":
        - 10.0.0.3
    upstream:
      - protocol: doh
        url: "https://dns.google/dns-query"
    upstreamTimeout: 3s
    debug: true              # debug-log only this profile's requests
  cloudflare:                # served at /cloudflare/dns-query (no static entries)
    upstream:
      - protocol: udp
        address: "1.1.1.1:53"
```

A client then picks its policy by URL:

```sh
# Default profile
curl --doh-url https://doh.example:5353/dns-query https://example.com
# "work" profile (filtered DNS / split-horizon)
curl --doh-url https://doh.example:5353/work/dns-query https://example.com
```

`debug` is per-profile: setting `debug: true` on `work` logs only the requests
that hit `/work/dns-query`, even while the default profile stays quiet. Each
debug line records which profile served it.

## Cert decryption

`tls.decrypt` selects how TLS key material is prepared. `auto` (the default)
detects by file extension: a `.pfx`/`.p12` source uses `pfx-prompt`; any other
source uses `none`. `external` is **never** auto-selected — it must be set
explicitly.

### `none` — plaintext PEM on disk

`certFile` + `keyFile` are read from disk as standard PEM and assembled with
`tls.X509KeyPair`. No decryption. Use this when your key is already unencrypted
on disk (e.g. issued by a public ACME CA).

### `pfx-prompt` — passphrase-protected PFX, prompted at startup

For `pfxFile`. The `.pfx`/`.p12` is read from disk and the **passphrase is read
without echo from the controlling terminal at startup** (`term.ReadPassword`).
The passphrase and raw PFX bytes are decoded in memory and zeroed immediately
afterwards.

> **Headless caveat**: this method requires an interactive terminal. It will
> **not** work as a background daemon / systemd unit / Windows service with no
> TTY. For unattended deployments use `none` (with an unencrypted key) or
> `external`.

### `external` — out-of-process decryptor via secure IPC

The most flexible strategy. `decrypt.external.command` is invoked as a
subprocess; the server passes it **only a file path** on argv and reads the
decrypted bytes from the tool's **stdout via an anonymous in-memory pipe** (never
a named pipe, unix socket, or TCP connection other processes could snoop). The
tool runs with a **minimal environment** (only `PATH`, plus `SystemRoot` on
Windows) and is bounded by `decrypt.external.timeout`.

The exact contract depends on which cert source is configured:

- **`certFile` + `keyFile` configured** → the tool is invoked **twice**:
  - `command <certFile>` → must write the **PEM certificate** (fullchain) to stdout.
  - `command <keyFile>` → must write the **PEM private key** to stdout.
- **`pfxFile` configured** → the tool is invoked **once**:
  - `command <pfxFile>` → must write a **decrypted PFX blob** to stdout. The
    server then decodes that blob locally with an **empty passphrase** using
    `go-pkcs12` (this is a **pfx → pfx** handoff: your tool takes an
    at-rest-encrypted PFX and returns a passphrase-free PFX).

**Fail-closed behavior**: any non-zero exit code, timeout, or read error causes
the server to **refuse to start** — partial stdout is discarded and no decrypted
material is retained.

## Testing the server

Quick check with `curl` (self-signed cert → `-k`):

```sh
# Build a base64url (unpadded) wire-format A query for example.com.
# With kdig (knot-dnsutils):
Q=$(kdig example.com A +noall +question | head -n1 | ...)  # or build the wire bytes yourself

# A practical one-liner using a tiny Python helper to produce the wire bytes:
Q=$(python3 -c "import dns.message,dns.name,base64; \
 m=dns.message.make_query('example.com','A'); \
 print(base64.urlsafe_b64encode(m.to_wire()).decode().rstrip('='))")

curl --http2 -k "https://127.0.0.1:5353/dns-query?dns=$Q" \
  -H 'accept: application/dns-message' --output - | xxd | head
```

POST works too — send the raw wire bytes with
`Content-Type: application/dns-message`:

```sh
curl --http2 -k -X POST "https://127.0.0.1:5353/dns-query" \
  -H 'content-type: application/dns-message' \
  --data-binary @query.wire --output answer.wire
```

To hit a **named profile** (defined under `profiles:` in the config), substitute
the profile segment into the path:

```sh
curl --http2 -k "https://127.0.0.1:5353/work/dns-query?dns=$Q" \
  -H 'accept: application/dns-message' --output - | xxd | head
```

`-k` skips certificate verification (useful for self-signed test certs); drop it
in production. `--http2` forces HTTP/2 (the server also serves HTTP/1.1 via
ALPN fallback).

## Known limitations / deferred work

These are intentional v1 scope decisions, not bugs:

- **No DoT or DoQ upstreams**: upstream resolvers may be plain UDP or DoH
  (DNS-over-HTTPS), but DNS-over-TLS (DoT) and DNS-over-QUIC (DoQ) are not
  implemented.
- **TC-bit / large UDP responses are not retried over TCP**: if an upstream UDP
  response sets the truncation (TC) bit, it is returned as-is. EDNS0 buffer-size
  upsizing and TCP retry are future work.
- **`pfx-prompt` needs a TTY**: it cannot run unattended (see
  [Cert decryption](#cert-decryption)).
- **No DNS-level caching or TTL manipulation**: every non-static query is
  forwarded.
- **OS-level tool hardening deferred**: see [Security model](#security-model).

## Project layout

```
.
├── cmd/decert-doh/          # main entry point (flag parsing -> app.Run)
└── internal/
    ├── app/             # server build + run lifecycle (TLS, h2, shutdown)
    ├── cert/            # in-memory TLS cert loading + decryption
    ├── config/          # YAML load, defaults, validation
    ├── dnscore/         # DNS wire-format resolve: static + upstream UDP/DoH
    └── doh/             # RFC 8484 HTTP handler
```

## Contributing

This is a focused single-purpose server. If you find a bug or a correctness
issue, please open an issue with a reproducible case. Pull requests that stay
within the project's scope (DoH serving, the three decrypt strategies, and
hardening of what already exists) are welcome.
