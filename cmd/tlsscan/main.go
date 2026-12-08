// tlsscan reads a list of hosts and reports, for each one, the TLS version the
// server negotiates, whether it supports post-quantum (hybrid ML-KEM) key
// exchange, and whether its certificate chain verifies.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"
)

func versionName(v uint16) string {
	return strings.ReplaceAll(tls.VersionName(v), " ", "")
}

// shortErr turns Go's verbose errors into a compact one-line reason.
func shortErr(err error) string {
	var (
		unk  x509.UnknownAuthorityError
		inv  x509.CertificateInvalidError
		host x509.HostnameError
	)
	switch {
	case errors.As(err, &unk):
		return "untrusted issuer"
	case errors.As(err, &host):
		return "hostname mismatch"
	case errors.As(err, &inv):
		switch inv.Reason {
		case x509.Expired:
			return "expired or not yet valid"
		default:
			return "invalid: " + inv.Error()
		}
	case errors.Is(err, errNoQUIC):
		return errNoQUIC.Error()
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	msg := strings.Join(strings.Fields(err.Error()), " ")
	msg = strings.TrimPrefix(msg, "dial tcp ")
	if len(msg) > 100 {
		msg = msg[:97] + "..."
	}
	return msg
}

func (r result) summary() string {
	if r.err != nil {
		return fmt.Sprintf("%-32s ERROR %s", r.t, familyErr(r.t, shortErr(r.err)))
	}
	pq := "PQ=no"
	if r.pq {
		pq = "PQ=yes (" + groupName(r.pqGroup) + ")"
	}
	cert := "CERT=ok"
	switch {
	case r.certUnread != nil:
		cert = "CERT=WARN (" + certNotChecked + ")"
	case r.certErr != nil:
		cert = "CERT=INVALID (" + shortErr(r.certErr) + ")"
	}
	line := fmt.Sprintf("%-32s %-7s %-34s %s", r.t, versionName(r.version), pq, cert)
	if r.certUnread != nil && r.t.proto != "" {
		line += "  ALPN=unconfirmed" // the HTTP version is only agreed later in the handshake
	}
	if r.ech != nil {
		line += "  " + r.ech.summary()
	}
	if r.cnsa1 != nil {
		line += "  CNSA1=" + r.cnsa1.short()
	}
	if r.cnsa2 != nil {
		line += "  CNSA2=" + r.cnsa2.short()
	}
	return line
}

func (r result) verbose() string {
	var b strings.Builder
	b.WriteString(r.summary() + "\n")
	if r.err != nil {
		fmt.Fprintf(&b, "    pq probe:      failed in %v: %v\n", r.pqProbe.took.Round(time.Millisecond), r.pqProbe.err)
		if r.classic != nil {
			fmt.Fprintf(&b, "    classic probe: failed in %v: %v\n", r.classic.took.Round(time.Millisecond), r.classic.err)
		}
		return b.String()
	}
	if r.addr != "" {
		fmt.Fprintf(&b, "    address:       %s (IPv%d)\n", r.addr, ipVersion(r.addr))
	}
	fmt.Fprintf(&b, "    cipher suite:  %s\n", r.cipher)
	if r.alpn != "" {
		fmt.Fprintf(&b, "    alpn:          %s\n", r.alpn)
	}
	switch {
	case r.goErr != nil:
		fmt.Fprintf(&b, "    handshake:     not completed; Go's ClientHello got: %s\n", shortErr(r.goErr))
		if r.certUnread != nil {
			fmt.Fprintf(&b, "    source:        the server's replies to hand-built ClientHellos\n")
			fmt.Fprintf(&b, "    cert warning:  %s\n", certNotChecked)
			fmt.Fprintf(&b, "    reason:        %s\n", shortErr(r.certUnread))
		} else {
			fmt.Fprintf(&b, "    source:        tlsscan's own TLS 1.3 handshake (a known cause is an ML-DSA chain, see go.dev/issue/82536)\n")
		}
	case r.pq && !r.pqHRR:
		fmt.Fprintf(&b, "    pq probe:      server selected %s (%v)\n", groupName(r.pqGroup), r.pqProbe.took.Round(time.Millisecond))
	default:
		fmt.Fprintf(&b, "    pq probe:      rejected PQ-only offer: %s\n", shortErr(r.pqProbe.err))
		fmt.Fprintf(&b, "    classic probe: ok (%v)\n", r.classic.took.Round(time.Millisecond))
	}
	if p := r.extraProbe; p != nil {
		took := p.took.Round(time.Millisecond)
		switch {
		case p.accepted:
			fmt.Fprintf(&b, "    group probe:   HelloRetryRequest selected %s (%v); Go cannot complete a handshake with it\n", groupName(p.group), took)
		case p.err != nil:
			fmt.Fprintf(&b, "    group probe:   inconclusive in %v: %s\n", took, shortErr(p.err))
		default:
			fmt.Fprintf(&b, "    group probe:   other registered PQ groups rejected (%v)\n", took)
		}
	}
	if len(r.certChain) > 0 {
		leaf := r.certChain[0]
		fmt.Fprintf(&b, "    cert subject:  %s\n", leaf.Subject)
		fmt.Fprintf(&b, "    cert issuer:   %s\n", leaf.Issuer)
		fmt.Fprintf(&b, "    cert validity: %s -> %s\n", leaf.NotBefore.Format("2006-01-02"), leaf.NotAfter.Format("2006-01-02"))
		fmt.Fprintf(&b, "    cert key/sig:  %s / %s\n", leaf.PublicKeyAlgorithm, leaf.SignatureAlgorithm)
		fmt.Fprintf(&b, "    cert SANs:     %d\n", len(leaf.DNSNames)+len(leaf.IPAddresses))
		fmt.Fprintf(&b, "    chain sent:    %d certs\n", len(r.certChain))
	}
	switch {
	case r.certUnread != nil: // warned above
	case r.certErr != nil:
		fmt.Fprintf(&b, "    cert error:    %v\n", r.certErr)
	default:
		fmt.Fprintf(&b, "    cert verified: yes (chain of %d to a trusted root)\n", len(r.verifiedChain))
	}
	if r.ech != nil {
		b.WriteString(r.ech.verbose())
	}
	for _, rep := range []*cnsaReport{r.cnsa1, r.cnsa2} {
		if rep == nil {
			continue
		}
		for _, k := range rep.checks {
			fmt.Fprintf(&b, "    cnsa%d %-7s %-5s %s\n", rep.profile, k.name+":", k.g, k.note)
		}
	}
	return b.String()
}

// parseHosts reads one host per line: "host" or "host:port" or "[v6]:port".
// Blank lines and '#' comments (whole-line or trailing) are ignored. A host
// without a port gets port.
func parseHosts(f *os.File, port string) ([]target, error) {
	var out []target
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		line = strings.TrimPrefix(strings.TrimPrefix(line, "https://"), "http://")
		line = strings.TrimSuffix(line, "/")
		t := target{host: line, port: port}
		if h, p, err := net.SplitHostPort(line); err == nil {
			t = target{host: h, port: p}
		} else {
			t.host = strings.Trim(line, "[]")
		}
		out = append(out, t)
	}
	return out, sc.Err()
}

// platformVerifier reports whether Go verifies chains with the OS's own
// verifier when VerifyOptions.Roots is nil: the Windows certificate store
// (CertGetCertificateChain) or the macOS/iOS keychain (SecTrustEvaluate).
// There the system pool is a placeholder with no Subjects, so it cannot be
// checked for emptiness.
func platformVerifier(goos string) bool {
	return goos == "windows" || goos == "darwin" || goos == "ios"
}

// loadRoots returns the roots to verify against: the -CAfile bundle, or nil
// for the OS trust store.
func loadRoots(caFile string) (*x509.CertPool, error) {
	if caFile == "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("loading OS certificate store: %w", err)
		}
		// On Unix, Go reads the roots from files and an empty pool means a
		// missing CA bundle (e.g. no ca-certificates package).
		if !platformVerifier(runtime.GOOS) && len(pool.Subjects()) == 0 { //nolint:staticcheck // only used as an emptiness check
			return nil, errors.New("OS certificate store is empty; use -CAfile to supply roots")
		}
		return nil, nil // nil Roots => Go uses the OS store
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s: no PEM certificates found", caFile)
	}
	return pool, nil
}

func main() {
	var (
		hostsFile  = flag.String("f", "tls-hosts", "file with hosts to scan, one per line")
		targetList = flag.String("target", "", "comma-separated hostnames, IPv4/IPv6 addresses (optionally :port) and CIDR prefixes to scan, instead of -f")
		port       = flag.Int("port", 443, "port for targets that do not name their own (host:port still wins)")
		httpList   = flag.String("http", "", "comma-separated HTTP versions to test, one line each: 1, 2 (TCP) and 3 (QUIC over UDP); default: one TCP handshake offering h2 and http/1.1")
		caFile     = flag.String("CAfile", "", "PEM bundle of trusted CA certificates (default: OS trust store)")
		conc       = flag.Int("c", 50, "number of concurrent scans")
		timeout    = flag.Duration("t", 10*time.Second, "timeout per handshake")
		only4      = flag.Bool("4", false, "force IPv4 for all connections")
		only6      = flag.Bool("6", false, "force IPv6 for all connections")
		dual       = flag.Bool("dual-stack", false, "scan every host over both IPv4 and IPv6 (one line per family)")
		verbose    = flag.Bool("verbose", false, "print detailed multi-line output per host")
		jsonOut    = flag.Bool("json", false, "emit one JSON object per host (JSON Lines), always fully detailed")
		ech        = flag.Bool("ech", false, "report Encrypted Client Hello: advertised in DNS HTTPS record and accepted by the server")
		cnsa1      = flag.Bool("cnsa-v1", false, "grade each host against NSA CNSA 1.0 (PP-26-4956); adds ~7 probes per host")
		cnsa2      = flag.Bool("cnsa-v2", false, "grade each host against NSA CNSA 2.0 (PP-26-4956); adds ~7 probes per host")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: %s [-4|-6|--dual-stack] [--verbose] [--json] [--ech] [--cnsa-v1] [--cnsa-v2] [-f tls-hosts | -target host,addr,cidr,...] [--port 443] [--http 1,2,3] [-CAfile ca.pem] [-c N] [-t 10s]\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	roots, err := loadRoots(*caFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	defaultPort, err := portString(*port)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	httpVersions, err := parseHTTPVersions(*httpList)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	targets, err := loadTargets(*hostsFile, *targetList, defaultPort)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	mode, err := pickIPMode(*only4, *only6, *dual)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	targets = withHTTP(withIPMode(targets, mode), httpVersions)
	if *conc < 1 {
		*conc = 1
	}

	s := &scanner{timeout: *timeout, roots: roots, ech: *ech, cnsa1: *cnsa1, cnsa2: *cnsa2}
	ctx := context.Background()

	enc := json.NewEncoder(os.Stdout) // one compact object per line
	// Scan concurrently but print in input order as results become ready.
	scanOrdered(targets, *conc, func(t target) result { return s.scan(ctx, t) }, func(r result) {
		if *jsonOut {
			if err := enc.Encode(r.toJSON()); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
		} else if *verbose {
			fmt.Print(r.verbose())
		} else {
			fmt.Println(r.summary())
		}
	})
}
