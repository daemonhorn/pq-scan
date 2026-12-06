package main

// --ech reports Encrypted Client Hello (RFC 9849 / draft-ietf-tls-esni) status.
//
//   - exposed: the host's DNS HTTPS record (RFC 9460) carries an "ech"
//     SvcParam holding an ECHConfigList.
//   - enabled: a TLS 1.3 handshake using that ECHConfigList is accepted by
//     the server (ConnectionState.ECHAccepted).

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const svcParamECH dnsmessage.SVCParamKey = 5 // RFC 9460 / ECH "ech" SvcParam

type echStatus int

const (
	echNone     echStatus = iota // no ech parameter in DNS
	echEnabled                   // advertised and accepted by the server
	echRejected                  // advertised, server rejected (stale or wrong config)
	echFailed                    // advertised, handshake failed for another reason
	echUnknown                   // DNS lookup failed, so unknown
)

func (s echStatus) String() string {
	return [...]string{"no", "enabled", "rejected", "failed", "unknown"}[s]
}

// echConfig is the decoded public part of one ECHConfig (RFC 9849 §4).
type echConfig struct {
	Version    uint16
	ID         uint8
	KEM        uint16
	Suites     int // number of (KDF, AEAD) pairs
	MaxNameLen uint8
	PublicName string
}

type echInfo struct {
	status       echStatus
	configs      []echConfig
	dnsServer    string
	retryOffered bool // server rejected but sent retry configs
	err          error
	took         time.Duration
}

func (e *echInfo) publicName() string {
	if len(e.configs) > 0 {
		return e.configs[0].PublicName
	}
	return ""
}

// parseECHConfigList decodes the public fields of an ECHConfigList.
func parseECHConfigList(b []byte) ([]echConfig, error) {
	if len(b) < 2 || int(binary.BigEndian.Uint16(b)) != len(b)-2 {
		return nil, errors.New("malformed ECHConfigList length")
	}
	b = b[2:]
	var out []echConfig
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, errors.New("truncated ECHConfig")
		}
		ver, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+n {
			return nil, errors.New("truncated ECHConfig")
		}
		body := b[4 : 4+n]
		b = b[4+n:]
		if ver != 0xfe0d { // unknown version: skip, per spec
			continue
		}
		// config_id(1) kem_id(2) public_key<2> cipher_suites<2> max_name_len(1) public_name<1> extensions<2>
		c := echConfig{Version: ver}
		if len(body) < 5 {
			return nil, errors.New("truncated ECHConfig contents")
		}
		c.ID, c.KEM = body[0], binary.BigEndian.Uint16(body[1:])
		body = body[3:]
		skip16 := func() ([]byte, bool) {
			if len(body) < 2 {
				return nil, false
			}
			l := int(binary.BigEndian.Uint16(body))
			if len(body) < 2+l {
				return nil, false
			}
			v := body[2 : 2+l]
			body = body[2+l:]
			return v, true
		}
		if _, ok := skip16(); !ok { // public key
			return nil, errors.New("truncated ECHConfig public key")
		}
		suites, ok := skip16()
		if !ok {
			return nil, errors.New("truncated ECHConfig cipher suites")
		}
		c.Suites = len(suites) / 4
		if len(body) < 2 {
			return nil, errors.New("truncated ECHConfig")
		}
		c.MaxNameLen = body[0]
		nl := int(body[1])
		if len(body) < 2+nl {
			return nil, errors.New("truncated ECHConfig public name")
		}
		c.PublicName = string(body[2 : 2+nl])
		out = append(out, c)
	}
	return out, nil
}

// systemDNS returns the system's DNS servers, looked up once per run.
var systemDNS = sync.OnceValue(func() []string {
	if servers := resolvConfServers("/etc/resolv.conf"); len(servers) > 0 {
		return servers
	}
	return goResolverServers()
})

// errNoDial refuses the DNS connections goResolverServers intercepts.
var errNoDial = errors.New("pq-scan: DNS server discovery only")

// goResolverServers returns the DNS servers Go's own resolver would use, as
// host:port. Go reads them from GetAdaptersAddresses on Windows (and from
// /etc/resolv.conf on Unix) and passes each one to Resolver.Dial as a literal
// IP address. Every dial is refused, so Go moves on to the next server and no
// query is ever sent. This is how --ech finds DNS servers on Windows.
func goResolverServers() []string {
	var (
		mu   sync.Mutex
		out  []string
		seen = map[string]bool{}
	)
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(_ context.Context, _, address string) (net.Conn, error) {
			mu.Lock()
			defer mu.Unlock()
			if !seen[address] {
				seen[address] = true
				out = append(out, address)
			}
			return nil, errNoDial
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r.LookupTXT(ctx, "dns-discovery.pq-scan.invalid.") // fails by design; only the dials matter
	mu.Lock()
	defer mu.Unlock()
	return out
}

// resolvConfServers returns the nameservers in a resolv.conf file as host:port.
func resolvConfServers(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) == 2 && fs[0] == "nameserver" {
			ip := fs[1]
			if i := strings.IndexByte(ip, '%'); i >= 0 { // zone id
				ip = ip[:i]
			}
			out = append(out, net.JoinHostPort(ip, "53"))
		}
	}
	return out
}

// queryHTTPS asks one DNS server for the HTTPS records of name, falling back
// to TCP if the UDP answer is truncated.
func queryHTTPS(ctx context.Context, server, name string, timeout time.Duration) ([]dnsmessage.HTTPSResource, error) {
	qname, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return nil, err
	}
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: qname, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET}},
	}
	wire, err := msg.Pack()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	resp, err := exchange(ctx, "udp", server, wire)
	if err != nil {
		return nil, err
	}
	hdr, recs, err := parseHTTPSAnswers(resp)
	if err != nil {
		return nil, err
	}
	if hdr.Truncated {
		if resp, err = exchange(ctx, "tcp", server, wire); err != nil {
			return nil, err
		}
		if hdr, recs, err = parseHTTPSAnswers(resp); err != nil {
			return nil, err
		}
	}
	if hdr.ID != msg.Header.ID {
		return nil, errors.New("DNS response ID mismatch")
	}
	switch hdr.RCode {
	case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError:
	default:
		return nil, fmt.Errorf("DNS %v", hdr.RCode)
	}
	return recs, nil
}

// parseHTTPSAnswers reads the header and the HTTPS records in the Answer
// section only. Authority and Additional are never decoded: servers put names
// there (e.g. SOA contact addresses with escaped dots) that dnsmessage rejects,
// which would otherwise turn a plain "no HTTPS record" answer into an error.
func parseHTTPSAnswers(msg []byte) (dnsmessage.Header, []dnsmessage.HTTPSResource, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(msg)
	if err != nil {
		return hdr, nil, err
	}
	if err := p.SkipAllQuestions(); err != nil {
		return hdr, nil, err
	}
	var out []dnsmessage.HTTPSResource
	for {
		h, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return hdr, out, nil
		}
		if err != nil {
			return hdr, nil, err
		}
		if h.Type != dnsmessage.TypeHTTPS {
			if err := p.SkipAnswer(); err != nil {
				return hdr, nil, err
			}
			continue
		}
		r, err := p.HTTPSResource()
		if err != nil {
			return hdr, nil, err
		}
		out = append(out, r)
	}
}

// exchange sends one DNS message and reads one reply over udp or tcp.
func exchange(ctx context.Context, network, server string, wire []byte) ([]byte, error) {
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	if network == "tcp" {
		wire = append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...)
	}
	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}
	if network == "udp" {
		buf := make([]byte, 65535)
		n, err := conn.Read(buf)
		return buf[:n], err
	}
	var l [2]byte
	if _, err := io.ReadFull(conn, l[:]); err != nil {
		return nil, err
	}
	buf := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err = io.ReadFull(conn, buf)
	return buf, err
}

// dnsTimeout is the per-server DNS timeout: -t, capped at 3s.
func (s *scanner) dnsTimeout() time.Duration { return min(s.timeout, 3*time.Second) }

// lookupECH returns every distinct ECHConfigList published for t. AliasMode
// records are followed one level.
func (s *scanner) lookupECH(ctx context.Context, t target) (lists [][]byte, server string, err error) {
	name := t.host
	if t.port != "443" {
		name = "_" + t.port + "._https." + t.host
	}
	servers := s.dnsServers
	if len(servers) == 0 {
		servers = systemDNS()
	}
	if len(servers) == 0 {
		return nil, "", errors.New("no DNS servers configured")
	}
	var recs []dnsmessage.HTTPSResource
	for _, srv := range servers {
		recs, err = queryHTTPS(ctx, srv, name, s.dnsTimeout())
		if err == nil {
			server = srv
			break
		}
	}
	if err != nil {
		return nil, "", err
	}
	seen := map[string]bool{}
	for depth := 0; depth < 2; depth++ {
		var alias string
		for _, r := range recs {
			if r.Priority == 0 { // AliasMode
				if n := strings.TrimSuffix(r.Target.String(), "."); n != "" {
					alias = n
				}
				continue
			}
			if v, ok := r.GetParam(svcParamECH); ok && !seen[string(v)] {
				seen[string(v)] = true
				lists = append(lists, v)
			}
		}
		if len(lists) > 0 || alias == "" {
			break
		}
		if recs, err = queryHTTPS(ctx, server, alias, s.dnsTimeout()); err != nil {
			return nil, server, err
		}
	}
	return lists, server, nil
}

// probeECH reports ECH exposure and acceptance for t.
func (s *scanner) probeECH(ctx context.Context, t target) *echInfo {
	start := time.Now()
	info := &echInfo{}
	defer func() { info.took = time.Since(start) }()

	if net.ParseIP(t.host) != nil { // no DNS name to look up
		return info
	}
	lists, server, err := s.lookupECH(ctx, t)
	info.dnsServer = server
	if err != nil {
		info.status, info.err = echUnknown, err
		return info
	}
	if len(lists) == 0 {
		return info // status echNone
	}
	for _, l := range lists {
		cfgs, perr := parseECHConfigList(l)
		if perr != nil {
			info.status, info.err = echFailed, perr
			continue
		}
		info.configs = append(info.configs, cfgs...)
	}

	info.status = echFailed
	for _, l := range lists {
		hctx, cancel := context.WithTimeout(ctx, s.timeout)
		d := &tls.Dialer{NetDialer: &net.Dialer{}, Config: &tls.Config{
			ServerName:                     t.host,
			MinVersion:                     tls.VersionTLS13,
			InsecureSkipVerify:             true, // trust is graded by the main CERT check
			EncryptedClientHelloConfigList: l,
			// On rejection Go otherwise verifies the cert against public_name
			// even with InsecureSkipVerify, which would misreport a rejecting
			// server as a failure. We only classify here; trust is graded by CERT.
			EncryptedClientHelloRejectionVerify: func(tls.ConnectionState) error { return nil },
		}}
		conn, err := d.DialContext(hctx, t.dialNetwork(), t.addr())
		cancel()
		if err == nil {
			st := conn.(*tls.Conn).ConnectionState()
			conn.Close()
			if st.ECHAccepted {
				info.status, info.err = echEnabled, nil
				return info
			}
			info.err = errors.New("handshake succeeded without ECH")
			continue
		}
		var rej *tls.ECHRejectionError
		if errors.As(err, &rej) {
			info.status, info.err = echRejected, errors.New("server rejected the advertised ECH config")
			info.retryOffered = len(rej.RetryConfigList) > 0
			continue
		}
		info.err = err
	}
	return info
}

// summary is the one-line column: ECH=no | ECH=enabled(public.name) |
// ECH=rejected | ECH=failed | ECH=unknown.
func (e *echInfo) summary() string {
	if e.status == echEnabled && e.publicName() != "" {
		return "ECH=enabled(" + e.publicName() + ")"
	}
	return "ECH=" + e.status.String()
}

func (e *echInfo) verbose() string {
	var b strings.Builder
	switch e.status {
	case echNone:
		fmt.Fprintf(&b, "    ech:           not advertised (no ech parameter in DNS HTTPS record)\n")
		return b.String()
	case echUnknown:
		fmt.Fprintf(&b, "    ech:           unknown, DNS lookup failed: %s\n", shortErr(e.err))
		return b.String()
	}
	fmt.Fprintf(&b, "    ech:           advertised via DNS HTTPS record (resolver %s)\n", e.dnsServer)
	for _, c := range e.configs {
		fmt.Fprintf(&b, "    ech config:    id=%d kem=%s public_name=%s suites=%d max_name_len=%d\n",
			c.ID, kemName(c.KEM)+kemNote(c.KEM), c.PublicName, c.Suites, c.MaxNameLen)
	}
	switch e.status {
	case echEnabled:
		fmt.Fprintf(&b, "    ech result:    accepted by server (%v)\n", e.took.Round(time.Millisecond))
	case echRejected:
		fmt.Fprintf(&b, "    ech result:    rejected; retry configs offered by server: %v\n", e.retryOffered)
	default:
		fmt.Fprintf(&b, "    ech result:    handshake failed: %s\n", shortErr(e.err))
	}
	return b.String()
}

// kemNote is shown after kemName in --verbose output only, so the JSON "kem"
// values stay plain identifiers.
func kemNote(id uint16) string {
	switch id {
	case 0x0030:
		return " (obsolete)"
	case 0x647a:
		return " (X-Wing)"
	}
	return ""
}

// kemName names an HPKE KEM ID from the IANA HPKE registry and draft-ietf-hpke-pq.
func kemName(id uint16) string {
	switch id {
	case 0x0010:
		return "DHKEM(P-256)"
	case 0x0011:
		return "DHKEM(P-384)"
	case 0x0012:
		return "DHKEM(P-521)"
	case 0x0020:
		return "DHKEM(X25519)"
	case 0x0021:
		return "DHKEM(X448)"
	case 0x0030:
		return "X25519Kyber768Draft00"
	case 0x0040:
		return "ML-KEM-512"
	case 0x0041:
		return "ML-KEM-768"
	case 0x0042:
		return "ML-KEM-1024"
	case 0x0050:
		return "MLKEM768-P256"
	case 0x0051:
		return "MLKEM1024-P384"
	case 0x647a: // draft-ietf-hpke-pq name; IANA lists it as X-Wing
		return "MLKEM768-X25519"
	}
	return fmt.Sprintf("kem-0x%04x", id)
}
