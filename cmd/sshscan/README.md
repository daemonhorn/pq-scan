# sshscan

Part of [pq-scan](../../README.md). Reports, for each SSH server, whether it supports post-quantum key
exchange and how its algorithms grade against NSA CNSA 1.0 / 2.0. Run from the repository root so the
default `ssh-hosts` is found.

```
bin/sshscan                          # scans ./ssh-hosts
bin/sshscan --cnsa-v1 --cnsa-v2      # add CNSA grades
bin/sshscan --verbose -f hosts.txt   # every advertised algorithm, per-check notes
bin/sshscan --json --dual-stack      # JSON Lines, one record per host per IP family
bin/sshscan -target git.example.com,192.0.2.0/24,2001:db8::22   # instead of a file
bin/sshscan -target 192.0.2.0/24 --port 2222   # another port
```

Options: `-f` hosts file (one `host` or `host --port N` per line), `--port` port for every target (default 22;
a hosts file line may set its own; the `host:port` form is rejected), `-target` comma-separated hostnames, IPv4/IPv6
addresses and CIDR prefixes to scan instead of `-f` (mutually exclusive;
same rules as `tlsscan -target`: IPv4 prefixes up to a /16, IPv6 prefixes unlimited and generated lazily), `-c` concurrency (50), `-t` timeout (10s),
`-4`, `-6`, `--dual-stack` (same semantics as `tlsscan`; default lets the OS choose), `--verbose`, `--json`,
`--cnsa-v1`, `--cnsa-v2`.

```
github.com:22   eb0202c0   PQ=yes (mlkem768x25519-sha256)   CNSA1=FAIL[kexweak,hostkey]  CNSA2=FAIL[kex,kexweak,hostkey]
```

## How it works

After the banner exchange an SSH server sends `SSH_MSG_KEXINIT` (RFC 4253 §7.1) listing **every**
key exchange, host key, cipher and MAC algorithm it accepts. `sshscan` reads that one plaintext packet;
it never needs to authenticate. A server must accept anything it advertises, so **"advertised" means
"supported"**: `PQ=yes (alg)` shows the server's most preferred post-quantum method, and `--verbose`
adds whether PQ is its overall first choice. It does not run a PQ key exchange to completion.

A second connection is made only when the server advertises RSA host keys: one classical ECDH exchange,
stopped as soon as the host key arrives, to measure the RSA modulus (the algorithm name does not carry
the key size). So a scan costs one connection, or two with RSA keys. Other host key properties come
from the algorithm names, which encode the curve and hash (OpenSSH only advertises algorithms it has a
key for). `ext-info-*` and `kex-strict-*` pseudo-algorithms are ignored.

## Checks

The advisory has no SSH-specific rules; these map its algorithm tables onto SSH names.
Grades are PASS / WARN / FAIL; a host's overall grade is its worst check.

| Check | CNSA 1.0 (Table II) | CNSA 2.0 (Table I) |
|---|---|---|
| `ver` | `SSH-2.0` passes; an `SSH-1.99` banner (also speaks SSHv1) fails | same |
| `kex` | `ecdh-sha2-nistp384` or `diffie-hellman-group15..18-sha512` (DH >= 3072) passes; `nistp521` only warns | any `mlkem1024*` method passes; ML-KEM-768 / `sntrup761` only, or classical only, fails |
| `kexweak` | fails if anything non-approved is advertised: `curve25519-*`, `ecdh-sha2-nistp256`, `group14` and smaller, any SHA-1 method. `ecdh-sha2-nistp521` and `diffie-hellman-group-exchange-sha256` (modulus size not visible) warn. PQ methods are ignored | fails if anything other than `mlkem1024*` is advertised, including classical P-384 and ML-KEM-768 hybrids |
| `hostkey` | worst advertised algorithm. `ecdsa-sha2-nistp384` passes; `rsa-sha2-512` passes at RSA >= 3072, warns at 2048; `nistp521`, ML-DSA-87 and composite ML-DSA-87 warn; `nistp256`, Ed25519, DSA, `ssh-rsa` (SHA-1), `rsa-sha2-256`, ML-DSA-44/65 fail | `ssh-mldsa-87` passes; composite ML-DSA-87 (`ssh-mldsa87-p384`, `ssh-ecdsa-nistp521-mldsa-87`) and classical `nistp384`/`nistp521`/RSA >= 3072 warn; everything else fails, including ML-DSA-44/65 and `ssh-mldsa44-ed25519` |
| `cipher` | `aes256-gcm@openssh.com` / `aes256-ctr` / `AEAD_AES_256_GCM`: only those passes; approved plus others (AES-128, ChaCha20, ...) warns; none approved fails | same |
| `mac` | `hmac-sha2-512[-etm@openssh.com]` / `AEAD_AES_256_GCM`: same shape as `cipher`; an empty MAC list passes when every cipher is AEAD | same |

`hmac-sha2-512` is accepted under CNSA 1.0 although Table II names SHA-384, because SSH defines no SHA-384 MAC.
ML-DSA host keys are matched by parameter set across the spellings in use: `ssh-mldsa-87` (draft-sfluhrer-ssh-mldsa,
Go's x/crypto/ssh, and the CNSA 2.0 SSH profile draft-becker-cnsa2-ssh-profile), the composites `ssh-mldsa44-ed25519`
(OpenSSH 10.6 default) and `ssh-mldsa87-p384` (draft-ietf-sshm-composite-sigs), the Open Quantum Safe fork's composites,
which name the classical algorithm first (`ssh-ecdsa-nistp521-mldsa-87`), and older `ssh-mldsa87` / `ml-dsa-87`,
each with or without a `-cert`, `-cert-v01@openssh.com` or `-cert-v01@golang.org` suffix. The CNSA 2.0 SSH profile
(draft-becker-cnsa2-ssh-profile-07) itself writes `ssh-mldsa87` in §4 and `ssh-mldsa-87` in Appendix A.2; both pass.
A composite on ML-DSA-87 warns under CNSA 2.0: the profile allows only ML-DSA-87 and says any other algorithm
"MUST NOT be negotiated", while NIST IR 8547 accepts dual signatures, so the composite is quantum-resistant but not
profile-compliant.

A non-empty MAC list is graded even when only AEAD ciphers are configured (OpenSSH always advertises MACs, though
none is negotiated with an AEAD cipher). Only an empty MAC list with all-AEAD ciphers is treated as no MAC in use.

## Caveats

- **Little tested against real servers:** `mlkem1024nistp384-sha384` (RFC 10042) and `ssh-mldsa-87` host keys
  have been seen live only from the Open Quantum Safe OpenSSH fork on the [test endpoint](../../testenv/setup.sh),
  as no OpenSSH release offers them. `mlkem1024-sha384` (draft-harrison-sshm-mlkem) is covered only by grading
  tests on synthetic server descriptions. OpenSSH 10.6's default `ssh-mldsa44-ed25519` has been seen live. Key
  exchange matching is by name prefix.
- Algorithm support is read, not exercised, so a misconfigured server could advertise something it
  then fails to negotiate.
- Pre-authentication connections that drop are logged by some servers and may count against OpenSSH
  `PerSourcePenalties`; hence the minimum of one or two connections per host.
- Certificate host key types (`*-cert-v01@openssh.com`) are graded by their base algorithm.

## Tests

`go test ./cmd/sshscan` starts unprivileged OpenSSH `sshd` instances on loopback with different
`KexAlgorithms` / `HostKey` / `Ciphers` / `MACs` settings (skipped if `sshd` or `ssh-keygen` is
missing or `sshd` cannot run as the current user) plus synthetic servers for the paths OpenSSH cannot produce.
