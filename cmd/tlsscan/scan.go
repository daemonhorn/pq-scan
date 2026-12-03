package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// target is one host:port to scan.
type target struct {
	host, port string
	network    string // "" (OS/Go chooses, the default), "tcp4" or "tcp6"
	tag        string // shown after the host in --dual-stack output: "v4" or "v6"
}

// dialNetwork is the network passed to every dial for this target.
func (t target) dialNetwork() string {
	if t.network == "" {
		return "tcp"
	}
	return t.network
}

func (t target) addr() string { return net.JoinHostPort(t.host, t.port) }

func (t target) String() string {
	hp := t.host + ":" + t.port
	if strings.Contains(t.host, ":") { // IPv6 literal
		hp = t.addr()
	}
	if t.tag != "" {
		hp += " [" + t.tag + "]"
	}
	return hp
}

// Key exchange groups used by the probes.
var (
	// allPQGroups is every post-quantum group Go can offer.
	allPQGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}
	// cnsa2Groups are the key exchanges that use ML-KEM-1024 (CNSA 2.0).
	cnsa2Groups = []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024}
	// cnsa1Groups are the classical groups CNSA 1.0 allows.
	cnsa1Groups = []tls.CurveID{tls.CurveP384, tls.CurveP521}
	// weakGroupsV1: groups CNSA 1.0 does not allow (anything but P-384).
	weakGroupsV1 = []tls.CurveID{tls.X25519, tls.CurveP256}
	// weakGroupsV2: everything but ML-KEM-1024 groups. Classical groups count
	// because the advisory (§5) says not to leave non-PQC defaults enabled.
	weakGroupsV2 = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519MLKEM768, tls.SecP256r1MLKEM768}
)

func isPQ(id tls.CurveID) bool {
	for _, g := range allPQGroups {
		if g == id {
			return true
		}
	}
	return false
}

func groupName(id tls.CurveID) string {
	switch id {
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case tls.MLKEM1024:
		return "MLKEM1024"
	case 0:
		return "none"
	}
	return fmt.Sprintf("group-0x%04x", uint16(id))
}

// probe is the outcome of one handshake attempt.
type probe struct {
	state *tls.ConnectionState
	err   error
	took  time.Duration
	addr  string // remote IP the handshake connected to
}

func (p probe) ok() bool { return p.err == nil }

// hello selects what a handshake probe offers. Zero values mean Go defaults.
type hello struct {
	groups       []tls.CurveID
	minV, maxV   uint16
	cipherSuites []uint16 // TLS 1.0-1.2 only; TLS 1.3 suites are not configurable in Go
}

// result is everything we learned about one target.
type result struct {
	t             target
	err           error  // set if no handshake succeeded at all
	addr          string // IP address the scan connected to
	version       uint16 // negotiated TLS version
	cipher        string
	alpn          string
	pq            bool
	pqGroup       tls.CurveID
	pqProbe       probe // handshake offering only post-quantum groups
	classic       *probe
	certErr       error // nil = chain verified
	certChain     []*x509.Certificate
	verifiedChain []*x509.Certificate // set when certErr == nil
	cnsa1, cnsa2  *cnsaReport         // set with --cnsa-v1 / --cnsa-v2
	ech           *echInfo            // set with --ech
}

type scanner struct {
	timeout time.Duration
	roots   *x509.CertPool // nil = OS trust store
	ech     bool           // report Encrypted Client Hello status
	// dnsServers are host:port resolvers for the ECH lookup; nil = /etc/resolv.conf.
	dnsServers []string
	cnsa1      bool // grade against CNSA 1.0
	cnsa2      bool // grade against CNSA 2.0
}

// handshake dials t and completes a TLS handshake offering h. Verification is
// deferred to verify() so a bad certificate does not hide the version / group.
func (s *scanner) handshake(ctx context.Context, t target, h hello) probe {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	cfg := &tls.Config{
		InsecureSkipVerify: true, // chain is verified separately, see verify()
		MinVersion:         tls.VersionTLS10,
		CurvePreferences:   h.groups,
		CipherSuites:       h.cipherSuites,
		NextProtos:         []string{"h2", "http/1.1"},
	}
	if h.minV != 0 {
		cfg.MinVersion = h.minV
	}
	if h.maxV != 0 {
		cfg.MaxVersion = h.maxV
	}
	if net.ParseIP(t.host) == nil {
		cfg.ServerName = t.host
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{}, Config: cfg}
	conn, err := d.DialContext(ctx, t.dialNetwork(), t.addr())
	if err != nil {
		return probe{err: err, took: time.Since(start)}
	}
	defer conn.Close()
	st := conn.(*tls.Conn).ConnectionState()
	return probe{state: &st, took: time.Since(start), addr: remoteIP(conn)}
}

func (s *scanner) scan(ctx context.Context, t target) result {
	r := result{t: t}

	// Probe 1: offer ONLY post-quantum groups. A successful handshake means
	// the server selected one of them; ConnectionState.CurveID says which.
	r.pqProbe = s.handshake(ctx, t, hello{groups: allPQGroups})
	final := r.pqProbe
	if final.ok() {
		r.pq = true
		r.pqGroup = final.state.CurveID
	} else {
		// Probe 2: default groups, to learn the version.
		c := s.handshake(ctx, t, hello{})
		r.classic = &c
		final = c
	}
	if !final.ok() {
		r.err = final.err
		return r
	}

	st := final.state
	r.addr = final.addr
	r.version = st.Version
	r.cipher = tls.CipherSuiteName(st.CipherSuite)
	r.alpn = st.NegotiatedProtocol
	r.certChain = st.PeerCertificates
	r.certErr, r.verifiedChain = s.verify(t, st.PeerCertificates)

	if s.ech {
		r.ech = s.probeECH(ctx, t)
	}
	if s.cnsa1 {
		r.cnsa1 = s.gradeCNSA(ctx, t, &r, cnsa1)
	}
	if s.cnsa2 {
		r.cnsa2 = s.gradeCNSA(ctx, t, &r, cnsa2)
	}
	return r
}

// verify checks the presented chain against the configured roots (OS store by
// default) and that the leaf matches the host name. On success it returns the
// verified chain, leaf first.
func (s *scanner) verify(t target, chain []*x509.Certificate) (error, []*x509.Certificate) {
	if len(chain) == 0 {
		return errors.New("no certificate presented"), nil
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
		return err, nil
	}
	return nil, chains[0]
}

// remoteIP returns the IP (without port) of conn's peer.
func remoteIP(conn net.Conn) string {
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return a.IP.String()
	}
	return ""
}

// ipVersion reports 4 or 6 for an IP string, 0 if it is not one.
func ipVersion(addr string) int {
	ip := net.ParseIP(addr)
	switch {
	case ip == nil:
		return 0
	case ip.To4() != nil:
		return 4
	}
	return 6
}
