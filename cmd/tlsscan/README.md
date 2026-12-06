# tlsscan

Part of [pq-scan](../../README.md). Run from the repository root so the default `scan-hosts` is found.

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
make                            # builds bin/tlsscan and bin/sshscan
bin/tlsscan                     # scans ./scan-hosts
bin/tlsscan --verbose           # multi-line detail per host
bin/tlsscan -f hosts.txt -CAfile ca.pem -c 100 -t 5s
bin/tlsscan -ip 192.0.2.10,198.51.100.0/28,2001:db8::/124   # addresses instead of a file
```

| Flag | Default | Meaning |
|---|---|---|
| `-f` | `scan-hosts` | hosts file, one `host` or `host:port` per line; `#` comments allowed |
| `-ip` | none | comma-separated IPv4/IPv6 addresses and CIDR prefixes to scan on port 443, instead of `-f` (mutually exclusive). See below |
| `-CAfile` | OS trust store | PEM bundle of trusted roots; **replaces** the OS store |
| `-c` | 50 | concurrent scans |
| `-t` | 10s | timeout per handshake |
| `-4` | off | force IPv4 for every connection |
| `-6` | off | force IPv6 for every connection |
| `--dual-stack` | off | scan each host over **both** families (one line per family); mutually exclusive with `-4`/`-6` |
| `--verbose` | off | cipher suite, ALPN, probe results, cert details |
| `--json` | off | one JSON object per host (JSON Lines), always fully detailed; `--verbose` is ignored |
| `--ech` | off | report Encrypted Client Hello: advertised in DNS and accepted by the server (see below) |
| `--cnsa-v1` | off | grade each host against NSA CNSA 1.0 (see below) |
| `--cnsa-v2` | off | grade each host against NSA CNSA 2.0 (see below); may be combined with `--cnsa-v1` |

Output is in input order.

### Trust store

Without `-CAfile`, chains are verified against the OS trust store:

| OS | Verified by |
|---|---|
| Windows | the Windows certificate store, via the CryptoAPI chain engine (`CertGetCertificateChain`) |
| macOS | the system keychain, via `SecTrustEvaluateWithError` |
| Linux, FreeBSD | Go's own verifier, using the system CA bundle (e.g. `/etc/ssl/certs/ca-certificates.crt`, `/usr/local/share/certs/ca-root-nss.crt`); `SSL_CERT_FILE` / `SSL_CERT_DIR` override it. If no bundle is found, tlsscan exits and asks for `-CAfile` |

The Windows and macOS verifiers can fetch missing intermediates (AIA) and pick up root updates, so a server
with an incomplete chain may show `CERT=ok` there but `CERT=INVALID (untrusted issuer)` on Linux or FreeBSD.
For results that match across platforms, pass the same `-CAfile` everywhere (for example Mozilla's bundle
from <https://curl.se/ca/cacert.pem>). With `-CAfile`, every platform uses Go's own verifier and only those roots.

### Address lists: `-ip`

`-ip` scans addresses instead of the hosts file. Each comma-separated item is an IPv4 or IPv6 address or a
CIDR prefix, always on port 443. Prefixes expand to every address in them, except that IPv4 prefixes shorter
than /31 skip the network and broadcast addresses. Host bits are ignored (`10.0.0.7/24` scans `10.0.0.0/24`),
duplicates are dropped, and at most 65536 addresses (an IPv4 /16 or IPv6 /112) are allowed.

No SNI is sent to an IP address, and the certificate is checked against the address, so most public servers
report `CERT=INVALID (hostname mismatch)`. `--ech` reports nothing for IP targets because there is no DNS name to look up.

### IP family: `-4`, `-6`, `--dual-stack`

By default nothing is forced: the OS and Go's dialer choose the address family. `-4` / `-6` dial `tcp4` / `tcp6` for
**every** probe of a host (handshakes, the CNSA raw ClientHello probe, the ECH handshake), so all results describe one family.
`--dual-stack` scans each hostname twice and tags the lines:

```
google.com:443 [v4]   TLS1.3  PQ=yes (X25519MLKEM768)  CERT=ok
google.com:443 [v6]   TLS1.3  PQ=yes (X25519MLKEM768)  CERT=ok
github.com:443 [v4]   TLS1.3  PQ=no                    CERT=ok
github.com:443 [v6]   ERROR no IPv6 address (no AAAA record)
```

IP-literal hosts only use their own family. `--json` records gain `address` (the IP connected to) and `ip_version`;
`--verbose` prints the address. The DNS lookup for `--ech` is unaffected by these flags.

### ECH: `--ech`

Adds an `ECH=` column. ECH is **exposed** when the host's DNS HTTPS record (RFC 9460) carries an `ech`
parameter, and **enabled** when a TLS 1.3 handshake using that ECHConfigList is accepted by the server.
The lookup uses the resolvers in `/etc/resolv.conf` (UDP, TCP on truncation, AliasMode followed one level; `_port._https.` for non-443 ports).

| Column | Meaning |
|---|---|
| `ECH=enabled(public.name)` | advertised in DNS and accepted by the server; `public.name` is the outer SNI |
| `ECH=rejected` | advertised, but the server rejected the config (stale DNS, or server has no ECH); `--verbose` shows whether retry configs were offered |
| `ECH=failed` | advertised, handshake failed for another reason |
| `ECH=unknown` | the DNS lookup failed |
| `ECH=no` | no `ech` parameter in DNS (also used for IP-literal hosts) |

`--verbose` adds the decoded configs (id, KEM, public name, cipher suites) and the resolver used.
Certificate trust is not checked in the ECH handshake; `CERT=` covers that.

### JSON output

`bin/tlsscan --json --cnsa-v2 | jq -c 'select(.cnsa_v2.overall=="FAIL") | .host'`

Fields: `host`, `port`, `error` (only when no handshake succeeded), `tls_version`, `cipher_suite`, `alpn`,
`pq{supported,group}`, `ech{status,advertised,enabled,public_name,configs[],retry_configs_offered,error}` (with `--ech`), `cert{valid,error,subject,issuer,not_before,not_after,key_algorithm,signature_algorithm,san_count,chain_sent,verified_chain_length}`
and, with `--cnsa-v1` / `--cnsa-v2`, `cnsa_v1` / `cnsa_v2` `{overall,checks[{name,grade,note}]}`. Inapplicable fields are omitted.

## How it works

1. **PQ probe:** handshake offering *only* post-quantum groups. In TLS 1.3 a successful handshake means the server selected one; `ConnectionState.CurveID` says which.
2. If that fails, a second handshake with default groups determines the TLS version.
3. Handshakes skip Go's built-in verification; the chain and host name are verified afterwards, so a bad certificate never hides the version/PQ result. Each line reports both.

## `--cnsa-v1` / `--cnsa-v2`: NSA CNSA grading

Adds a `CNSA1=` and/or `CNSA2=` column grading each host against the externally observable criteria in NSA
*Immediate Actions to Push Toward Post-Quantum* (PP-26-4956, Dec 2026), using the algorithm table for that
suite (Appendix Table II for CNSA 1.0, Table I for CNSA 2.0). Roughly 7 extra probes per profile per host.

```
google.com:443   TLS1.3  PQ=yes (X25519MLKEM768)  CERT=ok  CNSA1=FAIL[ver,kex,groups,cert]  CNSA2=FAIL[ver,groups,cert]
```

`--verbose` prints each criterion. The two profiles differ like this (all checks: PASS / WARN / FAIL):

| Check | CNSA 1.0 | CNSA 2.0 |
|---|---|---|
| `ver` (§2) | TLS 1.3 or 1.2 passes; accepting TLS 1.0/1.1 fails | only TLS 1.3 passes; TLS 1.2 or accepting 1.0/1.1 fails |
| `kex` (§2) | ECDH **P-384** accepted passes; P-521 only warns; else fails. PQ not required | **ML-KEM-1024** (`MLKEM1024` / `SecP384r1MLKEM1024`) passes; classical only or ML-KEM-768 only fails |
| `groups` (§2, §5) | fails if X25519 or P-256 accepted | fails if anything but ML-KEM-1024 groups accepted (incl. classical P-384/P-521, ML-KEM-768 hybrids) |
| `suite` (App.) | only AES-256-GCM-SHA384 passes; AES-128/ChaCha20 also enabled warns; no AES-256 fails | same |
| `cert` (§3, §4, App.) | whole chain: RSA >= 3072 or ECDSA P-384 with SHA-384 passes; RSA-2048, P-521 or SHA-512 warns; P-256, Ed25519, DSA, SHA-256 fail; ML-DSA-87 warns (outside CNSA 1.0) | **ML-DSA-87** passes; classical RSA >= 3072 / P-384 / P-521 with SHA-384/512 warns (CNSA 2.0 requires ML-DSA-87); weaker fails |

A host's overall grade is its worst check; the column lists the checks at that grade.
Probes that time out are graded WARN ("inconclusive"), not FAIL.

Not checked (organizational, or not observable from a remote handshake): inventory, IPsec/SSH/Wi-Fi,
code signing, vendor engagement, mitigation plans, isolation, live traffic detection; FFDHE group
size; whether TLS 1.2 hosts use the exact CNSA 1.0 suites beyond the AES-256-GCM-SHA384 probe.
The advisory targets national security systems, so expect nearly every public site to FAIL.

TLS 1.3 cipher suites cannot be restricted in Go's `crypto/tls`, so the `suite` check sends its own
minimal ClientHello (`cmd/tlsscan/rawprobe.go`) and reads the suite from the plaintext ServerHello.

## Notes

- "PQ" means a post-quantum key exchange group. The `CERT` check does not require PQ certificates; `--cnsa-v1` and `--cnsa-v2` recognize ML-DSA-87 certificates if a server presents one.
- A server reporting `PQ=no` may still support PQ under another SNI/port or only the pre-standard Kyber draft group.
- `scan-hosts` is a snapshot of the [Tranco](https://tranco-list.eu) top 1000 (2026-12-02), pruned to the **734** hosts that accept TCP connections. Tranco ranks domains by traffic, so the raw list includes infrastructure/CDN domains with no HTTPS site (`akamai.net`, `root-servers.net`...); the 266 that never connected over IPv4 or IPv6 in three runs are listed in `scan-hosts.removed` (original rank order) so they can be restored. Hosts that connect but then reset or send a TLS alert are kept, since the server is reachable. A few kept hosts still time out intermittently.
- **Toolchain:** `go.mod` pins `go 1.27.4`, the release that adds the ML-KEM-1024 groups, the `CurveID` result and ML-DSA certificate parsing in `crypto/tls`/`crypto/x509`. With the default `GOTOOLCHAIN=auto`, a system Go that is 1.27.4 or newer is used as is; an older one downloads (checksum-verified) the pinned toolchain. With `GOTOOLCHAIN=local` and an older Go the build fails. Go's `crypto/tls` depends on dozens of std-internal packages, so it is not vendored into the repo.

## Tests

`go test ./...` runs local TLS servers (TLS 1.2, TLS 1.3 with/without PQ, expired and untrusted certs) and CNSA grading cases. One test uses `openssl s_server` for TLS 1.0/1.1 (skipped if absent), because Go 1.27 servers cannot speak them.
