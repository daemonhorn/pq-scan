# Building pq-scan

Both tools (`tlsscan`, `sshscan`) are pure Go with no cgo, so every platform needs only a Go toolchain.
`make` is optional; it is a thin wrapper around `go build`.

## Requirements

- **Go 1.27.4 or newer.** `go.mod` pins it. With `GOTOOLCHAIN=auto` (Go's default), a system Go **1.21 or
  newer** downloads the pinned toolchain automatically and checks its checksum. Go older than 1.21 cannot
  do this, so install a current Go from <https://go.dev/dl/>.
- Some distribution packages set `GOTOOLCHAIN=local`, which turns the download off. Check with
  `go env GOTOOLCHAIN`. If it prints `local`, build with `GOTOOLCHAIN=auto make` or run
  `go env -w GOTOOLCHAIN=auto` once.
- No network access is needed for dependencies: `golang.org/x/net/dns/dnsmessage` is vendored in `vendor/`.
  The only download is the Go toolchain itself, and only when the system Go is older than 1.27.4.

Run the binaries from the repository root so they find the default host lists (`scan-hosts`, `ssh-hosts`),
or pass `-f <file>`.

## Make targets

| Target | Does |
|---|---|
| `make` / `make all` | builds `bin/tlsscan` and `bin/sshscan` |
| `make test` | `go test ./...` |
| `make vet` | `go vet ./...` |
| `make clean` | removes `bin/` |

The `Makefile` works with GNU make and BSD make.

---

## Windows 11

Windows has no `make` by default, so use `go build` directly. Add the `.exe` suffix yourself; `go build -o`
uses the name exactly as given.

```powershell
winget install GoLang.Go          # skip if `go version` already shows 1.21+
git clone https://github.com/daemonhorn/pq-scan.git
cd pq-scan
go build -trimpath -o bin\tlsscan.exe .\cmd\tlsscan
go build -trimpath -o bin\sshscan.exe .\cmd\sshscan
go test ./...
bin\tlsscan.exe --cnsa-v2
```

If you have GNU make (from MSYS2, Git for Windows SDK, or `winget install ezwinports.make`), `make` works
from a Git Bash or MSYS2 shell. It writes `bin/tlsscan` and `bin/sshscan` without the `.exe` suffix, so rename
them or use the commands above.

## FreeBSD

```sh
pkg install go git
git clone https://github.com/daemonhorn/pq-scan.git
cd pq-scan
make            # BSD make is fine; gmake also works
make test
bin/tlsscan --cnsa-v2
```

If `pkg` provides a Go older than 1.21, install the `freebsd-amd64` (or `freebsd-arm64`) archive from
<https://go.dev/dl/> to `/usr/local/go` and put `/usr/local/go/bin` first in `PATH`.

## Debian

```sh
sudo apt install golang-go git make
go version      # must be 1.21+ for the automatic toolchain download
git clone https://github.com/daemonhorn/pq-scan.git
cd pq-scan
make
make test
bin/tlsscan --cnsa-v2
```

Debian 12 (bookworm) packages Go 1.19, which is too old. Use `bookworm-backports`
(`sudo apt install -t bookworm-backports golang-go`) or the official archive:

```sh
curl -LO https://go.dev/dl/go1.27.4.linux-amd64.tar.gz
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go1.27.4.linux-amd64.tar.gz
export PATH=/usr/local/go/bin:$PATH
```

Debian 13 (trixie) and newer package a Go that is recent enough.

## Ubuntu

```sh
sudo apt install golang-go git make
go version      # must be 1.21+
git clone https://github.com/daemonhorn/pq-scan.git
cd pq-scan
make
make test
bin/tlsscan --cnsa-v2
```

Ubuntu 24.04 and newer package a recent enough Go. On 22.04 (Go 1.18), use `sudo snap install go --classic`
or the official archive shown under Debian.

## Rocky Linux

```sh
sudo dnf install golang git make
go version              # must be 1.21+
go env GOTOOLCHAIN      # RHEL-family packages often set this to "local"
git clone https://github.com/daemonhorn/pq-scan.git
cd pq-scan
GOTOOLCHAIN=auto make
make test
bin/tlsscan --cnsa-v2
```

Rocky 9 and 10 AppStream ship a Go that can download the pinned toolchain. If `go env GOTOOLCHAIN`
prints `local`, keep the `GOTOOLCHAIN=auto` prefix (or run `go env -w GOTOOLCHAIN=auto`). Otherwise the
build fails with `go.mod requires go >= 1.27.4`. Rocky 8 can use the official archive shown under Debian.

## macOS

> Untested on a Mac host. Cross-compiled `darwin/amd64` and `darwin/arm64` binaries build cleanly from Windows.

```sh
xcode-select --install   # provides git and make
brew install go          # or the .pkg installer from https://go.dev/dl/
git clone https://github.com/daemonhorn/pq-scan.git
cd pq-scan
make
make test
bin/tlsscan --cnsa-v2
```

Binaries built on the Mac run directly. A binary built elsewhere and downloaded through a browser gets a
quarantine attribute that Gatekeeper blocks. Clear it with `xattr -d com.apple.quarantine bin/tlsscan`.
The Go linker ad-hoc signs `darwin/arm64` binaries, which Apple silicon requires.

---

## Cross-compiling

Because there is no cgo, any host can build for any target by setting `GOOS`/`GOARCH`:

| Target | `GOOS` | `GOARCH` |
|---|---|---|
| Windows 11 (x64 / ARM) | `windows` | `amd64` / `arm64` |
| FreeBSD | `freebsd` | `amd64` / `arm64` |
| Debian, Ubuntu, Rocky | `linux` | `amd64` / `arm64` |
| macOS (Intel / Apple silicon) | `darwin` | `amd64` / `arm64` |

POSIX shell:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/tlsscan-linux-amd64 ./cmd/tlsscan
```

PowerShell:

```powershell
$env:CGO_ENABLED='0'; $env:GOOS='freebsd'; $env:GOARCH='amd64'
go build -trimpath -o bin\tlsscan-freebsd-amd64 .\cmd\tlsscan
Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED
```

The Linux binaries are statically linked and run unchanged on Debian, Ubuntu and Rocky.
