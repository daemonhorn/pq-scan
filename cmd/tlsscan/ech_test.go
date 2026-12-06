package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// newECHKey returns an ECHConfigList (as published in DNS) plus the server key.
func newECHKey(t *testing.T, id uint8, publicName string) (list []byte, key tls.EncryptedClientHelloKey) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u16 := func(b []byte, v uint16) []byte { return binary.BigEndian.AppendUint16(b, v) }
	body := []byte{id}
	body = u16(body, 0x0020) // DHKEM(X25519, HKDF-SHA256)
	body = u16(body, 32)
	body = append(body, priv.PublicKey().Bytes()...)
	body = u16(body, 4) // one suite: HKDF-SHA256 + AES-128-GCM
	body = u16(body, 0x0001)
	body = u16(body, 0x0001)
	body = append(body, 64, byte(len(publicName)))
	body = append(body, publicName...)
	body = u16(body, 0) // no extensions
	cfg := u16(nil, 0xfe0d)
	cfg = u16(cfg, uint16(len(body)))
	cfg = append(cfg, body...)
	list = append(u16(nil, uint16(len(cfg))), cfg...)
	return list, tls.EncryptedClientHelloKey{Config: cfg, PrivateKey: priv.Bytes(), SendAsRetry: true}
}

// fakeDNS answers every HTTPS query with an HTTPS record carrying echList
// (or no records when echList is nil) and returns its address.
func fakeDNS(t *testing.T, echList []byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil || len(q.Questions) != 1 {
				continue
			}
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: q.Header.ID, Response: true, RecursionAvailable: true},
				Questions: q.Questions,
			}
			if echList != nil {
				rec := dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName(".")}}
				rec.SetParam(svcParamECH, echList)
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &rec,
				}}
			}
			if out, err := resp.Pack(); err == nil {
				pc.WriteTo(out, from)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func echScan(t *testing.T, srv *tls.Config, dns string) *echInfo {
	t.Helper()
	tgt := serve(t, srv)
	s := &scanner{timeout: 5 * time.Second, ech: true, dnsServers: []string{dns}}
	return s.probeECH(context.Background(), tgt)
}

func TestECHEnabled(t *testing.T) {
	p := newPKI(t, time.Now().Add(time.Hour))
	list, key := newECHKey(t, 7, "public.example")
	info := echScan(t, &tls.Config{Certificates: []tls.Certificate{p.leaf}, EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{key}}, fakeDNS(t, list))
	if info.status != echEnabled {
		t.Fatalf("status = %v err=%v, want enabled", info.status, info.err)
	}
	if info.publicName() != "public.example" || info.configs[0].ID != 7 || info.configs[0].KEM != 0x0020 {
		t.Errorf("config wrong: %+v", info.configs)
	}
	if got := info.summary(); got != "ECH=enabled(public.example)" {
		t.Errorf("summary = %q", got)
	}
}

func TestECHStaleConfigRejected(t *testing.T) {
	p := newPKI(t, time.Now().Add(time.Hour))
	_, serverKey := newECHKey(t, 1, "public.example")
	staleList, _ := newECHKey(t, 2, "public.example") // DNS advertises a key the server lacks
	info := echScan(t, &tls.Config{Certificates: []tls.Certificate{p.leaf}, EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{serverKey}}, fakeDNS(t, staleList))
	if info.status != echRejected || !info.retryOffered {
		t.Fatalf("status = %v retry=%v err=%v, want rejected with retry configs", info.status, info.retryOffered, info.err)
	}
}

func TestECHAdvertisedButServerLacksECH(t *testing.T) {
	p := newPKI(t, time.Now().Add(time.Hour))
	list, _ := newECHKey(t, 1, "public.example")
	info := echScan(t, &tls.Config{Certificates: []tls.Certificate{p.leaf}}, fakeDNS(t, list))
	if info.status != echRejected || info.retryOffered {
		t.Fatalf("status = %v retry=%v err=%v, want rejected without retry configs", info.status, info.retryOffered, info.err)
	}
}

func TestECHNotAdvertised(t *testing.T) {
	p := newPKI(t, time.Now().Add(time.Hour))
	info := echScan(t, &tls.Config{Certificates: []tls.Certificate{p.leaf}}, fakeDNS(t, nil))
	if info.status != echNone || info.summary() != "ECH=no" {
		t.Fatalf("status = %v, want no", info.status)
	}
}

func TestECHDNSUnreachableIsUnknown(t *testing.T) {
	p := newPKI(t, time.Now().Add(time.Hour))
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0") // bound but silent
	defer pc.Close()
	tgt := serve(t, &tls.Config{Certificates: []tls.Certificate{p.leaf}})
	s := &scanner{timeout: time.Second, ech: true, dnsServers: []string{pc.LocalAddr().String()}}
	info := s.probeECH(context.Background(), tgt)
	if info.status != echUnknown {
		t.Fatalf("status = %v, want unknown", info.status)
	}
}

func TestParseECHConfigListRejectsMalformed(t *testing.T) {
	list, _ := newECHKey(t, 1, "x.example")
	if _, err := parseECHConfigList(list); err != nil {
		t.Fatalf("valid list rejected: %v", err)
	}
	for _, bad := range [][]byte{nil, {0, 5, 1}, list[:len(list)-3]} {
		if _, err := parseECHConfigList(bad); err == nil {
			t.Errorf("malformed list %x accepted", bad)
		}
	}
}

func TestECHInResultAndJSON(t *testing.T) {
	p := newPKI(t, time.Now().Add(time.Hour))
	list, key := newECHKey(t, 3, "pn.example")
	tgt := serve(t, &tls.Config{Certificates: []tls.Certificate{p.leaf}, EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{key}})
	s := &scanner{timeout: 5 * time.Second, roots: p.pool, ech: true, dnsServers: []string{fakeDNS(t, list)}}
	r := s.scan(context.Background(), tgt)
	if r.ech == nil || r.ech.status != echEnabled {
		t.Fatalf("ech = %+v", r.ech)
	}
	j := r.toJSON()
	if j.ECH == nil || !j.ECH.Enabled || !j.ECH.Advertised || j.ECH.PublicName != "pn.example" || j.ECH.Configs[0].KEM != "DHKEM(X25519)" {
		t.Errorf("json ech wrong: %+v", j.ECH)
	}
}

// A "no HTTPS record" answer whose SOA contact name has an escaped dot (a
// label containing 0x2e) is rejected by dnsmessage.Unpack; it must still be
// read as "no ECH", not "unknown".
func TestECHNODATAWithUnparseableSOA(t *testing.T) {
	soaName := []byte{3, 'a', '.', 'b', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0} // label "a.b" contains a dot
	rdata := append([]byte{2, 'n', 's', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0}, soaName...)
	rdata = append(rdata, make([]byte, 20)...) // serial, refresh, retry, expire, minimum

	respond := func(q []byte) []byte {
		out := append([]byte(nil), q[:2]...)                  // ID
		out = append(out, 0x81, 0x80, 0, 1, 0, 0, 0, 1, 0, 0) // response, 1 question, 0 answers, 1 authority
		out = append(out, q[12:]...)                          // question section
		out = append(out, 0xc0, 0x0c, 0, 6, 0, 1, 0, 0, 0, 60, byte(len(rdata)>>8), byte(len(rdata)))
		return append(out, rdata...)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(respond(buf[:n]), from)
		}
	}()

	// Guard: confirm the fixture really trips dnsmessage's full unpack.
	var probe dnsmessage.Message
	if probe.Unpack(respond(mustQuery(t, "localhost"))) == nil {
		t.Skip("dnsmessage accepts this SOA; fixture no longer exercises the bug")
	}

	p := newPKI(t, time.Now().Add(time.Hour))
	info := echScan(t, &tls.Config{Certificates: []tls.Certificate{p.leaf}}, pc.LocalAddr().String())
	if info.status != echNone {
		t.Fatalf("status = %v err=%v, want no", info.status, info.err)
	}
}

func mustQuery(t *testing.T, name string) []byte {
	t.Helper()
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 1, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET}},
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKEMName(t *testing.T) {
	for id, want := range map[uint16]string{
		0x0020: "DHKEM(X25519)", 0x0021: "DHKEM(X448)", 0x0030: "X25519Kyber768Draft00",
		0x0040: "ML-KEM-512", 0x0042: "ML-KEM-1024", 0x0051: "MLKEM1024-P384",
		0x647a: "MLKEM768-X25519", 0x1234: "kem-0x1234",
	} {
		if got := kemName(id); got != want {
			t.Errorf("kemName(%#04x) = %q, want %q", id, got, want)
		}
	}
	if kemNote(0x647a) != " (X-Wing)" || kemNote(0x0030) != " (obsolete)" || kemNote(0x0042) != "" {
		t.Error("kemNote")
	}
}

func TestResolvConfServers(t *testing.T) {
	p := filepath.Join(t.TempDir(), "resolv.conf")
	os.WriteFile(p, []byte("# comment\nnameserver 192.0.2.53\nsearch example.com\nnameserver fe80::1%eth0\nnameserver 2001:db8::53\n"), 0o644)
	got := strings.Join(resolvConfServers(p), ",")
	if want := "192.0.2.53:53,[fe80::1]:53,[2001:db8::53]:53"; got != want {
		t.Errorf("resolvConfServers = %s, want %s", got, want)
	}
	if s := resolvConfServers(filepath.Join(t.TempDir(), "missing")); s != nil {
		t.Errorf("missing file: %v", s)
	}
}

// TestGoResolverServers checks that DNS servers are discovered through Go's
// resolver: the only source on Windows, where there is no /etc/resolv.conf.
func TestGoResolverServers(t *testing.T) {
	servers := goResolverServers()
	if len(servers) == 0 {
		t.Skip("no DNS servers configured on this machine")
	}
	for _, s := range servers {
		host, port, err := net.SplitHostPort(s)
		if err != nil || port != "53" || net.ParseIP(host) == nil {
			t.Errorf("server %q is not a literal IP:53", s)
		}
	}
	t.Logf("discovered %v", servers)
}
