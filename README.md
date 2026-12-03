# tlsscan

Scans hosts and reports, one line per host:

- the **TLS version** the server negotiates
- whether it supports **post-quantum key exchange**, and which group it selects (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`)
- whether its **certificate chain verifies** against the OS trust store (or a `-CAfile` bundle)

```
google.com:443                   TLS1.3  PQ=yes (X25519MLKEM768)  CERT=ok
azure.com:443                    TLS1.3  PQ=no                    CERT=ok
expired.example:443              TLS1.2  PQ=no                    CERT=INVALID (expired or not yet valid)
nonexistent.example:443          ERROR dial tcp: lookup nonexistent.example: no such host
```

## Usage

```
go build -o tlsscan .
./tlsscan                       # scans ./scan-hosts
./tlsscan --verbose             # multi-line detail per host
./tlsscan -f hosts.txt -CAfile ca.pem -c 100 -t 5s
```

| Flag | Default | Meaning |
|---|---|---|
| `-f` | `scan-hosts` | hosts file, one `host` or `host:port` per line; `#` comments allowed |
| `-CAfile` | OS trust store | PEM bundle of trusted roots; **replaces** the OS store |
| `-c` | 50 | concurrent scans |
| `-t` | 10s | timeout per handshake |
| `--verbose` | off | cipher suite, ALPN, probe results, cert details |
| `--json` | off | one JSON object per host (JSON Lines), always fully detailed; `--verbose` is ignored |
| `--cnsa` | off | grade each host against the NSA CNSA 1.0/2.0 criteria (see below) |

Output is in input order.

### JSON output

`./tlsscan --json --cnsa | jq -c 'select(.cnsa.overall=="FAIL") | .host'`

Fields: `host`, `port`, `error` (only when no handshake succeeded), `tls_version`, `cipher_suite`, `alpn`,
`pq{supported,group}`, `cert{valid,error,subject,issuer,not_before,not_after,key_algorithm,signature_algorithm,san_count,chain_sent,verified_chain_length}`
and, with `--cnsa`, `cnsa{overall,checks[{name,grade,note}]}`. Inapplicable fields are omitted.

## How it works

1. **PQ probe:** handshake offering *only* post-quantum groups. In TLS 1.3 a successful handshake means the server selected one; `ConnectionState.CurveID` says which.
2. If that fails, a second handshake with default groups determines the TLS version.
3. Handshakes skip Go's built-in verification; the chain and host name are verified afterwards, so a bad certificate never hides the version/PQ result. Each line reports both.

## `--cnsa`: NSA CNSA grading

Adds a `CNSA=` column grading each host against the externally observable criteria in NSA
*Immediate Actions to Push Toward Post-Quantum* (PP-26-4956, Dec 2026). Roughly 7 extra probes per host.

```
google.com:443   TLS1.3  PQ=yes (X25519MLKEM768)  CERT=ok  CNSA=FAIL[ver,groups,cert]
```

`--cnsa --verbose` prints each criterion:

| Check | Source | PASS | WARN | FAIL |
|---|---|---|---|---|
| `ver` | §2 | TLS 1.3, TLS 1.0/1.1 rejected | TLS 1.2 (only with CNSA 1.0 algorithms) | accepts TLS 1.0/1.1 |
| `kex` | §2, Appendix | accepts `MLKEM1024` / `SecP384r1MLKEM1024` | only classical P-384/P-521 (CNSA 1.0 interim) | neither (incl. ML-KEM-768 only) |
| `groups` | §2, §5 | rejects X25519, P-256, ML-KEM-768 hybrids | probe inconclusive | accepts any of those |
| `suite` | Appendix | only AES-256-GCM-SHA384 | AES-256 accepted but AES-128/ChaCha20 also on | AES-256 not accepted |
| `cert` | §3, §4, Appendix | whole chain: RSA >= 3072 or ECDSA P-384/P-521 or ML-DSA-87, SHA-384/512 signatures | RSA-2048 (legacy) | P-256, Ed25519, DSA, SHA-256 signatures, other ML-DSA sets |

A host's overall grade is its worst check; the column lists the checks at that grade.
Probes that time out are graded WARN ("inconclusive"), not FAIL.

Not checked (organizational, or not observable from a remote handshake): inventory, IPsec/SSH/Wi-Fi,
code signing, vendor engagement, mitigation plans, isolation, live traffic detection; FFDHE group
size; whether TLS 1.2 hosts use the exact CNSA 1.0 suites beyond the AES-256-GCM-SHA384 probe.
The advisory targets national security systems, so expect nearly every public site to FAIL.

TLS 1.3 cipher suites cannot be restricted in Go's `crypto/tls`, so the `suite` check sends its own
minimal ClientHello (`rawprobe.go`) and reads the suite from the plaintext ServerHello.

## Notes

- "PQ" means a post-quantum key exchange group. The `CERT` check does not require PQ certificates; `--cnsa` recognizes ML-DSA-87 certificates if a server presents one.
- A server reporting `PQ=no` may still support PQ under another SNI/port or only the pre-standard Kyber draft group.
- `scan-hosts` is a snapshot of the [Tranco](https://tranco-list.eu) top 1000 (2026-12-02). Tranco ranks domains by traffic, so it includes infrastructure/CDN domains with no HTTPS site; those show as `ERROR`.
- **Toolchain:** `go.mod` pins `go 1.27.4`, the release that adds the ML-KEM-1024 groups, the `CurveID` result and ML-DSA certificate parsing in `crypto/tls`/`crypto/x509`. With the default `GOTOOLCHAIN=auto`, a system Go that is 1.27.4 or newer is used as is; an older one downloads (checksum-verified) the pinned toolchain. With `GOTOOLCHAIN=local` and an older Go the build fails. Go's `crypto/tls` depends on dozens of std-internal packages, so it is not vendored into the repo.

## Tests

`go test ./...` runs local TLS servers (TLS 1.2, TLS 1.3 with/without PQ, expired and untrusted certs) and CNSA grading cases. One test uses `openssl s_server` for TLS 1.0/1.1 (skipped if absent), because Go 1.27 servers cannot speak them.
