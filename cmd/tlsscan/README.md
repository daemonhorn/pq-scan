# tlsscan

Part of [pq-scan](../../README.md). Run from the repository root so the default `tls-hosts` is found.

Scans hosts and reports, one line per host:

- the **TLS version** the server negotiates
- whether it supports **post-quantum key exchange**, and which group it selects (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`;
  also `MLKEM512`, `MLKEM768`, `SecP256r1MLKEM512`, `MLKEM512X25519`, `curveSM2MLKEM768`, `MLKEM1024X448`, which Go cannot
  negotiate and are detected from a HelloRetryRequest)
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
bin/tlsscan                     # scans ./tls-hosts
bin/tlsscan --verbose           # multi-line detail per host
bin/tlsscan -f hosts.txt -CAfile ca.pem -c 100 -t 5s
bin/tlsscan -target example.com,192.0.2.10,198.51.100.0/28,2001:db8::/124   # instead of a file
bin/tlsscan -target example.com --port 8443          # another port
bin/tlsscan -target cloudflare.com --http 1,2,3      # HTTP/1.1, HTTP/2 and HTTP/3 (QUIC), one line each
```

| Flag | Default | Meaning |
|---|---|---|
| `-f` | `tls-hosts` | hosts file, one `host` or `host:port` per line; `#` comments allowed |
| `-target` | none | comma-separated hostnames, IPv4/IPv6 addresses (each optionally `:port`) and CIDR prefixes to scan, instead of `-f` (mutually exclusive). See below |
| `--port` | 443 | port for every target that does not name its own, from `-f` or `-target`; an explicit `host:port` wins |
| `--http` | off | comma-separated HTTP versions to test, one line per host per version: `1` (or `1.1`), `2`, `3` (see below) |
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

### Target lists: `-target`

`-target` scans the named targets instead of the hosts file. Each comma-separated item is a hostname, an IPv4 or
IPv6 address, or a CIDR prefix. Hostnames and addresses may carry a port (`example.com:8443`, `192.0.2.1:8443`,
`[2001:db8::1]:8443`); otherwise, and for every address in a prefix, the `--port` value (default 443) is used. Prefixes expand to every
address in them, except that IPv4 prefixes shorter than /31 skip the network and broadcast addresses. Host bits
are ignored (`10.0.0.7/24` scans `10.0.0.0/24`) and duplicates (including overlapping prefixes) are dropped.
IPv4 prefixes are limited to a /16. IPv6 prefixes are not limited: a /48 works, and its addresses are generated
as the scan goes, so memory stays flat, but a /48 holds 2^80 addresses and will not finish; stop it with Ctrl-C.

No SNI is sent to an IP address, and the certificate is checked against the address, so most public servers
report `CERT=INVALID (hostname mismatch)`. `--ech` reports nothing for IP targets because there is no DNS name to look up.

### HTTP versions: `--http`

Without `--http`, each host gets one TLS-over-TCP handshake that offers both `h2` and `http/1.1`, and the server
picks. `--http` tests the versions you name instead, one line per host per version:

```
cloudflare.com:443 [h1]   TLS1.3  PQ=yes (X25519MLKEM768)  CERT=ok
cloudflare.com:443 [h2]   TLS1.3  PQ=yes (X25519MLKEM768)  CERT=ok
cloudflare.com:443 [h3]   TLS1.3  PQ=yes (X25519MLKEM768)  CERT=ok
github.com:443 [h3]       ERROR no QUIC response (UDP timeout)
```

| Value | Transport | Counts as offered when |
|---|---|---|
| `1` / `1.1` | TLS over TCP | the handshake succeeds offering only `http/1.1` (a server that ignores ALPN speaks HTTP/1.1) |
| `2` | TLS over TCP | the server selects `h2`; otherwise `ERROR HTTP/2 not offered (ALPN)` |
| `3` | **QUIC over UDP** | a QUIC v1 handshake completes with ALPN `h3` |

No HTTP request is sent. PQ, certificate, `--ech` and `--cnsa-v*` results are reported for each line, and a server
can differ between TCP and UDP (for example, accept ML-KEM-1024 or AES-256 on one only). Notes on HTTP/3:

- UDP port 443 (or `--port`) must be open both ways. A host without HTTP/3, or a firewall dropping UDP, shows as a
  timeout, which takes the full `-t`. Over a large host list, expect many; a shorter `-t` helps.
- `Alt-Svc` and the DNS HTTPS record are not consulted: the port you give is the port tried.
- A hostname is tried at one address (IPv4 preferred unless `-6` or `--dual-stack`), without the fallback to other
  addresses that TCP connections have.
- QUIC carries TLS 1.3 only, so the CNSA `ver` check passes without probing TLS 1.0/1.1.
- With `1` or `2`, the ALPN restriction applies to the handshakes that produce the line; the CNSA and ECH probes
  describe the TCP port as a whole.

The QUIC implementation is `golang.org/x/net/quic` (vendored), which its authors still describe as a work in
progress. The ClientHello probes Go cannot express are sent in hand-built QUIC Initial packets (`quicprobe.go`).

### IP family: `-4`, `-6`, `--dual-stack`

By default nothing is forced: the OS and Go's dialer choose the address family. `-4` / `-6` dial `tcp4` / `tcp6` (`udp4` / `udp6` for HTTP/3) for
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
The lookup queries the system's DNS servers directly (UDP, TCP on truncation, AliasMode followed one level;
`_port._https.` for non-443 ports). They come from `/etc/resolv.conf`; where there is none (Windows), from the
servers Go's own resolver uses, which on Windows are those of each active adapter that has a default gateway.

| Column | Meaning |
|---|---|
| `ECH=enabled(public.name)` | advertised in DNS and accepted by the server; `public.name` is the outer SNI |
| `ECH=rejected` | advertised, but the server rejected the config (stale DNS, or server has no ECH); `--verbose` shows whether retry configs were offered |
| `ECH=failed` | advertised, handshake failed for another reason |
| `ECH=unknown` | the DNS lookup failed |
| `ECH=no` | no `ech` parameter in DNS (also used for IP-literal hosts) |

`--verbose` adds the decoded configs (id, KEM, public name, cipher suites) and the resolver used. KEMs are named from the
IANA HPKE registry and draft-ietf-hpke-pq: DHKEM P-256/384/521, X25519, X448; ML-KEM-512/768/1024 (`0x0040`-`0x0042`);
MLKEM768-P256, MLKEM1024-P384; `0x647a` MLKEM768-X25519 (IANA: X-Wing); `0x0030` X25519Kyber768Draft00 (obsolete).
`--verbose` adds the X-Wing and obsolete labels; the JSON `kem` values are the bare names.
Certificate trust is not checked in the ECH handshake; `CERT=` covers that.

### JSON output

`bin/tlsscan --json --cnsa-v2 | jq -c 'select(.cnsa_v2.overall=="FAIL") | .host'`

Fields: `host`, `port`, `http_version` (with `--http`: `1.1`, `2` or `3`), `error` (only when no handshake succeeded), `tls_version`, `cipher_suite`, `alpn`,
`pq{supported,group,hello_retry_only}`, `ech{status,advertised,enabled,public_name,configs[],retry_configs_offered,error}` (with `--ech`), `handshake_incomplete` and `cert_warning` (see "Servers Go cannot handshake with"), `cert{valid,error,subject,issuer,not_before,not_after,key_algorithm,signature_algorithm,san_count,chain_sent,verified_chain_length}`
and, with `--cnsa-v1` / `--cnsa-v2`, `cnsa_v1` / `cnsa_v2` `{overall,checks[{name,grade,note}]}`. Inapplicable fields are omitted.

## How it works

1. **PQ probe:** handshake offering *only* post-quantum groups. In TLS 1.3 a successful handshake means the server selected one; `ConnectionState.CurveID` says which.
2. If that fails, a second handshake with default groups determines the TLS version.
3. **Group probe:** if the server negotiated TLS 1.3 without PQ, a raw ClientHello offers only the registered PQ
   groups Go cannot speak (`MLKEM1024X448` `0x11EF`, `MLKEM768` `0x0201`, `curveSM2MLKEM768` `0x11EE`, `MLKEM512` `0x0200`,
   `SecP256r1MLKEM512` `0x11E9`, `MLKEM512X25519` `0x11EA`) with an empty key_share list. A server that supports one
   must answer with a HelloRetryRequest naming it (RFC 8446 §4.1.4); that group is reported as `PQ=yes (...)`,
   with `hello_retry_only` in JSON, though no handshake is completed. The obsolete Kyber draft groups
   `0x6399`/`0x639A` are not probed.
4. **Fallback:** if the server answers Go's ClientHello with `handshake_failure`, hand-built ClientHellos are tried
   (see [Servers Go cannot handshake with](#servers-go-cannot-handshake-with)). Only if those get no TLS 1.3 reply
   either is the host reported as `ERROR`.
5. Handshakes skip Go's built-in verification; the chain and host name are verified afterwards, so a bad certificate never hides the version/PQ result. Each line reports both.

### Servers Go cannot handshake with

Go 1.27 leaves ML-DSA out of the `signature_algorithms_cert` extension to work around faulty middleboxes
([go.dev/issue/82536](https://go.dev/issue/82536)). A server that enforces that list and has an ML-DSA certificate
chain therefore refuses every Go handshake, as OpenSSL-based servers do (for example
`test.openquantumsafe.org:6357`). `tlsscan` then probes the server with its own ClientHellos and, over TCP,
**decrypts the certificate with its own TLS 1.3 handshake** (`handshake.go`):

```
test.openquantumsafe.org:6357  TLS1.3  PQ=yes (MLKEM1024)  CERT=INVALID (untrusted issuer)
```

- The handshake goes as far as the server's `CertificateVerify`, whose signature is checked, so the server has shown
  it holds the certificate's key. The chain is then verified and graded like any other. The connection is closed
  without being completed, and no application data is sent.
- Key exchange can be computed for X25519, P-256/384/521, `X25519MLKEM768`, `SecP256r1MLKEM768`,
  `SecP384r1MLKEM1024`, `MLKEM768` and `MLKEM1024`. Signatures can be checked for ECDSA, RSA-PSS, Ed25519 and ML-DSA.
- `--verbose` says `source: tlsscan's own TLS 1.3 handshake`; JSON has `handshake_incomplete: true`.
- CNSA key exchange, group and cipher suite checks use hand-built probes.
- `--ech` cannot test acceptance, so a host that advertises ECH shows `ECH=failed`.

**`CERT=WARN (not checked: Go cannot complete the handshake)`** means the certificate could not be read: over HTTP/3
(QUIC is not implemented here), with a group or signature scheme not listed above (for example `MLKEM1024X448`,
composite ML-DSA or SLH-DSA), or if the server asks for a second ClientHello. `--verbose` gives the reason. The
certificate is then neither verified nor graded (the CNSA `cert` check is WARN), JSON has `cert_warning` and no `cert`
object, and with `--http` the line adds `ALPN=unconfirmed`.

The same fallback covers a server whose only key exchange groups are ones Go cannot offer.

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
| `kex` (§2) | ECDH **P-384** accepted passes; P-521 only warns; else fails. PQ not required | **ML-KEM-1024** (`MLKEM1024` / `SecP384r1MLKEM1024`) passes; `MLKEM1024X448` only warns (X448 is not a CNSA algorithm); classical only or ML-KEM-512/768 only fails |
| `groups` (§2, §5) | fails if X25519 or P-256 accepted | fails if anything but ML-KEM-1024 groups accepted (incl. classical P-384/P-521, ML-KEM-512/768 pure or hybrid, `curveSM2MLKEM768`); warns if `MLKEM1024X448` is also accepted |
| `suite` (App.) | only AES-256-GCM-SHA384 passes; AES-128/ChaCha20 also enabled warns; no AES-256 fails | same |
| `cert` (§3, §4, App.) | whole chain: RSA >= 3072 or ECDSA P-384 with SHA-384 passes; RSA-2048, P-521 or SHA-512 warns; P-256, Ed25519, DSA, SHA-256 fail; ML-DSA-87 and composite ML-DSA-87 warn (outside CNSA 1.0) | **ML-DSA-87** passes; composite ML-DSA-87 (e.g. `MLDSA87-ECDSA-P384-SHA512`) and classical RSA >= 3072 / P-384 / P-521 with SHA-384/512 warn (CNSA 2.0 specifies ML-DSA-87 alone); weaker fails |

A host's overall grade is its worst check; the column lists the checks at that grade.
Probes that time out, or that a QUIC server closes without a TLS alert, are graded WARN ("inconclusive"), not FAIL.

Not checked (organizational, or not observable from a remote handshake): inventory, IPsec/SSH/Wi-Fi,
code signing, vendor engagement, mitigation plans, isolation, live traffic detection; FFDHE group
size; whether TLS 1.2 hosts use the exact CNSA 1.0 suites beyond the AES-256-GCM-SHA384 probe.
The advisory targets national security systems, so expect nearly every public site to FAIL.

Composite ML-DSA (RFC 10073) and SLH-DSA (RFC 9909) keys and signatures are not parsed by Go's `crypto/x509`;
`cmd/tlsscan/pqoid.go` recognizes them by OID. Composites built on ML-DSA-44/65 fail; SLH-DSA fails under both
profiles (it is in neither CNSA suite). A leaf with one of these keys cannot complete a Go handshake, so in practice
they are graded when they appear as an intermediate or root.

Groups Go cannot offer are checked with the HelloRetryRequest group probe (see How it works): under CNSA 2.0
the `kex` check falls back to it for `MLKEM1024X448`, and the `groups` check uses it for the non-ML-KEM-1024
groups and then `MLKEM1024X448`. These probes run only for TLS 1.3 servers, and only when the earlier probes
did not already decide the check. The obsolete Kyber draft groups `0x6399`/`0x639A` are not probed.

Composite ML-DSA-87 grades WARN, not PASS, under CNSA 2.0: the CNSA 2.0 TLS, SSH and PKIX profiles
(draft-becker-cnsa2-tls-profile, draft-becker-cnsa2-ssh-profile, draft-jenkins-cnsa2-pkix-profile) allow only pure
ML-DSA-87 (`id-ml-dsa-87`) and forbid other signature algorithms. NIST IR 8547 accepts dual signatures when one
component is approved, so a composite is quantum-resistant, but it is not profile-compliant.

TLS 1.3 cipher suites cannot be restricted in Go's `crypto/tls`, so the `suite` check sends its own
minimal ClientHello (`cmd/tlsscan/rawprobe.go`) and reads the suite from the plaintext ServerHello.

## Notes

- "PQ" means a post-quantum key exchange group. The `CERT` check does not require PQ certificates; `--cnsa-v1` and `--cnsa-v2` recognize ML-DSA, composite ML-DSA and SLH-DSA certificates.
- A server reporting `PQ=no` may still support PQ under another SNI/port, or only through a group tlsscan does not probe (see the `groups` note above).
- `tls-hosts` is a snapshot of the [Tranco](https://tranco-list.eu) top 1000 (2026-12-02), pruned to the **734** hosts that accept TCP connections. Tranco ranks domains by traffic, so the raw list includes infrastructure/CDN domains with no HTTPS site (`akamai.net`, `root-servers.net`...); the 266 that never connected over IPv4 or IPv6 in three runs are listed in `tls-hosts.removed` (original rank order) so they can be restored. Hosts that connect but then reset or send a TLS alert are kept, since the server is reachable. A few kept hosts still time out intermittently.
- **Toolchain:** `go.mod` pins `go 1.27.4`, the release that adds the ML-KEM-1024 groups, the `CurveID` result and ML-DSA certificate parsing in `crypto/tls`/`crypto/x509`. With the default `GOTOOLCHAIN=auto`, a system Go that is 1.27.4 or newer is used as is; an older one downloads (checksum-verified) the pinned toolchain. With `GOTOOLCHAIN=local` and an older Go the build fails. Go's `crypto/tls` depends on dozens of std-internal packages, so it is not vendored into the repo.

## Tests

`go test ./...` runs local TLS and QUIC servers (TLS 1.2, TLS 1.3 with/without PQ, expired and untrusted certs, HTTP/1.1, 2 and 3) and CNSA grading cases. One test uses `openssl s_server` for TLS 1.0/1.1 (skipped if absent), because Go 1.27 servers cannot speak them.
