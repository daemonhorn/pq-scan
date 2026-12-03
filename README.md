# tlsscan

Scans hosts and reports, one line per host:

- the **TLS version** the server negotiates
- whether it supports **post-quantum key exchange** (hybrid `X25519MLKEM768`)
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

Output is in input order.

## How it works

1. **PQ probe:** handshake offering *only* `X25519MLKEM768`. In TLS 1.3 a successful handshake means the server selected it.
2. If that fails, a second handshake with default classical groups determines the TLS version.
3. Handshakes skip Go's built-in verification; the chain and host name are verified afterwards, so a bad certificate never hides the version/PQ result. Each line reports both.

## Notes

- "PQ" here means the hybrid key exchange group deployed on the web today. PQ certificates/signatures (ML-DSA) are not detected.
- A server reporting `PQ=no` may still support PQ under another SNI/port or only the pre-standard Kyber draft group.
- `scan-hosts` is a snapshot of the [Tranco](https://tranco-list.eu) top 1000 (2026-12-02). Tranco ranks domains by traffic, so it includes infrastructure/CDN domains with no HTTPS site; those show as `ERROR`.
- Requires Go 1.24+.

## Tests

`go test ./...` runs local TLS servers (TLS 1.2, TLS 1.3 with/without PQ, expired and untrusted certs).
