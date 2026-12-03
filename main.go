// tlsscan reads a list of hosts and reports, for each one, the TLS version the
// server negotiates, whether it supports post-quantum (hybrid ML-KEM) key
// exchange, and whether its certificate chain verifies.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// pqGroup is the hybrid post-quantum key exchange deployed on the web today.
const pqGroup = tls.X25519MLKEM768

// target is one host:port to scan.
type target struct {
	host, port string
}

func (t target) addr() string { return net.JoinHostPort(t.host, t.port) }

func (t target) String() string {
	if strings.Contains(t.host, ":") { // IPv6 literal
		return t.addr()
	}
	return t.host + ":" + t.port
}

// probe is the outcome of one handshake attempt.
type probe struct {
	state *tls.ConnectionState
	err   error
	took  time.Duration
}

// result is everything we learned about one target.
type result struct {
	t         target
	err       error  // set if no handshake succeeded at all
	version   uint16 // negotiated TLS version
	cipher    string
	alpn      string
	pq        bool
	pqProbe   probe // handshake offering only the PQ group
	classic   *probe
	certErr   error // nil = chain verified
	certChain []*x509.Certificate
	verifiedN int // length of the verified chain, if any
}

type scanner struct {
	timeout time.Duration
	roots   *x509.CertPool // nil = OS trust store
}

// handshake dials t and completes a TLS handshake offering the given key
// exchange groups (nil = Go's defaults). Verification is deferred to verify()
// so a bad certificate does not hide the version / PQ result.
func (s *scanner) handshake(ctx context.Context, t target, groups []tls.CurveID) probe {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	cfg := &tls.Config{
		InsecureSkipVerify: true, // chain is verified separately, see verify()
		MinVersion:         tls.VersionTLS10,
		CurvePreferences:   groups,
		NextProtos:         []string{"h2", "http/1.1"},
	}
	if net.ParseIP(t.host) == nil {
		cfg.ServerName = t.host
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{}, Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", t.addr())
	if err != nil {
		return probe{err: err, took: time.Since(start)}
	}
	defer conn.Close()
	st := conn.(*tls.Conn).ConnectionState()
	return probe{state: &st, took: time.Since(start)}
}

func (s *scanner) scan(ctx context.Context, t target) result {
	r := result{t: t}

	// Probe 1: offer ONLY the hybrid PQ group. A successful handshake proves
	// the server selected it (TLS 1.3 requires a shared group).
	r.pqProbe = s.handshake(ctx, t, []tls.CurveID{pqGroup})
	final := r.pqProbe
	if final.err == nil {
		r.pq = true
	} else {
		// Probe 2: default classical groups, to learn the version.
		c := s.handshake(ctx, t, nil)
		r.classic = &c
		final = c
	}
	if final.err != nil {
		r.err = final.err
		return r
	}

	st := final.state
	r.version = st.Version
	r.cipher = tls.CipherSuiteName(st.CipherSuite)
	r.alpn = st.NegotiatedProtocol
	r.certChain = st.PeerCertificates
	r.certErr, r.verifiedN = s.verify(t, st.PeerCertificates)
	return r
}

// verify checks the presented chain against the configured roots (OS store by
// default) and that the leaf matches the host name.
func (s *scanner) verify(t target, chain []*x509.Certificate) (error, int) {
	if len(chain) == 0 {
		return errors.New("no certificate presented"), 0
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	chains, err := chain[0].Verify(x509.VerifyOptions{
		DNSName:       t.host,
		Roots:         s.roots,
		Intermediates: inter,
	})
	if err != nil {
		return err, 0
	}
	return nil, len(chains[0])
}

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
		return fmt.Sprintf("%-32s ERROR %s", r.t, shortErr(r.err))
	}
	pq := "PQ=no"
	if r.pq {
		pq = "PQ=yes (X25519MLKEM768)"
	}
	cert := "CERT=ok"
	if r.certErr != nil {
		cert = "CERT=INVALID (" + shortErr(r.certErr) + ")"
	}
	return fmt.Sprintf("%-32s %-7s %-24s %s", r.t, versionName(r.version), pq, cert)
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
	fmt.Fprintf(&b, "    cipher suite:  %s\n", r.cipher)
	if r.alpn != "" {
		fmt.Fprintf(&b, "    alpn:          %s\n", r.alpn)
	}
	if r.pq {
		fmt.Fprintf(&b, "    pq probe:      server selected X25519MLKEM768 (%v)\n", r.pqProbe.took.Round(time.Millisecond))
	} else {
		fmt.Fprintf(&b, "    pq probe:      rejected X25519MLKEM768-only offer: %s\n", shortErr(r.pqProbe.err))
		fmt.Fprintf(&b, "    classic probe: ok (%v)\n", r.classic.took.Round(time.Millisecond))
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
	if r.certErr != nil {
		fmt.Fprintf(&b, "    cert error:    %v\n", r.certErr)
	} else {
		fmt.Fprintf(&b, "    cert verified: yes (chain of %d to a trusted root)\n", r.verifiedN)
	}
	return b.String()
}

// parseHosts reads one host per line: "host" or "host:port" or "[v6]:port".
// Blank lines and '#' comments (whole-line or trailing) are ignored.
func parseHosts(f *os.File) ([]target, error) {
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
		t := target{host: line, port: "443"}
		if h, p, err := net.SplitHostPort(line); err == nil {
			t = target{host: h, port: p}
		} else {
			t.host = strings.Trim(line, "[]")
		}
		out = append(out, t)
	}
	return out, sc.Err()
}

func loadRoots(caFile string) (*x509.CertPool, error) {
	if caFile == "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("loading OS certificate store: %w", err)
		}
		if len(pool.Subjects()) == 0 { //nolint:staticcheck // only used as an emptiness check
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
		hostsFile = flag.String("f", "scan-hosts", "file with hosts to scan, one per line")
		caFile    = flag.String("CAfile", "", "PEM bundle of trusted CA certificates (default: OS trust store)")
		conc      = flag.Int("c", 50, "number of concurrent scans")
		timeout   = flag.Duration("t", 10*time.Second, "timeout per handshake")
		verbose   = flag.Bool("verbose", false, "print detailed multi-line output per host")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: %s [--verbose] [-f scan-hosts] [-CAfile ca.pem] [-c N] [-t 10s]\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	roots, err := loadRoots(*caFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	f, err := os.Open(*hostsFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	targets, err := parseHosts(f)
	f.Close()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	if *conc < 1 {
		*conc = 1
	}

	s := &scanner{timeout: *timeout, roots: roots}
	ctx := context.Background()

	// Scan concurrently but print in input order as results become ready.
	slots := make([]chan result, len(targets))
	for i := range slots {
		slots[i] = make(chan result, 1)
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < *conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				slots[i] <- s.scan(ctx, targets[i])
			}
		}()
	}
	go func() {
		for i := range targets {
			jobs <- i
		}
		close(jobs)
	}()

	for _, ch := range slots {
		r := <-ch
		if *verbose {
			fmt.Print(r.verbose())
		} else {
			fmt.Println(r.summary())
		}
	}
	wg.Wait()
}
