# pq-scan

Command-line scanners that report post-quantum (PQ) readiness and grade servers against the NSA
CNSA 1.0 / CNSA 2.0 algorithm tables from *Immediate Actions to Push Toward Post-Quantum*
(NSA PP-26-4956, Dec 2026).

| Tool | Scans | Reports |
|---|---|---|
| [`tlsscan`](cmd/tlsscan/README.md) | TLS servers (HTTP/1.1, HTTP/2 and HTTP/3 over QUIC) | negotiated TLS version, PQ key exchange group, certificate validity, Encrypted Client Hello, CNSA 1.0/2.0 grade |
| [`sshscan`](cmd/sshscan/README.md) | SSH servers | PQ key exchange support, CNSA 1.0/2.0 grade of key exchange, host keys, ciphers and MACs |

Both read a host list, scan concurrently, print **one line per host** (more with `--verbose`, JSON Lines
with `--json`), and share the options `-f`, `-target` (hostnames, addresses and CIDR prefixes instead of a hosts file), `--port` (default 443 / 22), `-c`, `-t`, `-4`, `-6`, `--dual-stack`, `--cnsa-v1`, `--cnsa-v2`.
`tlsscan --http 1,2,3` tests specific HTTP versions, including HTTP/3 over QUIC/UDP.

```
$ bin/tlsscan --cnsa-v2
cloudflare.com:443   TLS1.3  PQ=yes (X25519MLKEM768)  CERT=ok  CNSA2=FAIL[ver,kex,groups,cert]

$ bin/sshscan --cnsa-v1
github.com:22        eb0202c0  PQ=yes (mlkem768x25519-sha256)  CNSA1=FAIL[kexweak,hostkey]
```

## Build

```
make          # bin/tlsscan and bin/sshscan
make test
```

See [`Makefile.md`](Makefile.md) for per-platform instructions (Windows 11, FreeBSD, Debian, Ubuntu, Rocky Linux,
macOS) and cross-compiling.

Run from the repository root so the default host lists are found: `tls-hosts` (the Tranco top 1000,
pruned to 734 reachable hosts; the 266 removed are in `tls-hosts.removed`) and `ssh-hosts` (a few public Git SSH endpoints).

The end of `tls-hosts` has two reference hosts that are not from Tranco: `test.openquantumsafe.org` and
`kms-fips.us-east-1.amazonaws.com`. As of 2026-12-03 they were the closest public endpoints found to CNSA 2.0:
both accept ML-KEM-1024 (`SecP384r1MLKEM1024`) and negotiate TLS 1.3. Both still grade `CNSA2=FAIL[groups,cert]`:
they also accept `X25519MLKEM768`, and their certificates are ECDSA P-256 and RSA-2048, not ML-DSA-87.
No public host passed either CNSA version in the scan that found them, so these are near-misses, not passing examples.

A third entry, `test.openquantumsafe.org --port 6357` (added 2026-12-06), accepts only `MLKEM1024` and has an ML-DSA-87
server certificate. Go cannot complete a handshake with it, so `tlsscan` reads the certificate with its
[own handshake](cmd/tlsscan/README.md#servers-go-cannot-handshake-with). It reports `CERT=INVALID (untrusted issuer)`
(its test root is private, and had expired on 2026-11-30) and `CNSA2=FAIL[cert]`: its intermediate certificate is
signed with RSA/SHA-256.

`go.mod` pins Go 1.27.4 for the ML-KEM-1024 groups, the negotiated-group API and ML-DSA certificate
support in `crypto/tls`. With the default `GOTOOLCHAIN=auto`, a system Go that is 1.27.4 or newer is
used as is; an older one downloads the pinned toolchain (checksum-verified). `crypto/tls` depends on
dozens of std-internal packages, so it cannot be vendored. The third-party dependencies are vendored in
`vendor/`: `golang.org/x/net` (`dns/dnsmessage` for `tlsscan --ech`, `quic` for `tlsscan --http 3`) and the
parts of `golang.org/x/crypto` and `golang.org/x/sys` that `quic` imports.

## Grading

`--cnsa-v1` and `--cnsa-v2` grade each server **PASS / WARN / FAIL** per check, against Table II (CNSA 1.0:
AES-256, P-384, SHA-384, RSA/DH >= 3072) or Table I (CNSA 2.0: ML-KEM-1024, ML-DSA-87, AES-256). The
column shows the worst grade and the checks at that grade, e.g. `CNSA2=FAIL[kex,hostkey]`. The advisory
targets national security systems, so expect nearly every public server to FAIL. Organizational items
in the advisory (inventory, mitigation plans, vendor engagement, live traffic detection) are not
observable from a remote scan and are out of scope.

## Layout

```
cmd/tlsscan/   TLS scanner
cmd/sshscan/   SSH scanner
tls-hosts      default TLS host list (+ tls-hosts.removed)
ssh-hosts      default SSH host list
vendor/        vendored dependencies
testenv/       build and setup scripts and test CA roots for private PQ and CNSA test endpoints
```

The two tools share behavior, not code: the host-file parsing, IP-family handling and grade types in
`cmd/sshscan` are copies of those in `cmd/tlsscan`.
