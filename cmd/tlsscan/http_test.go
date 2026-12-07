package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/quic"
)

// serveQUIC starts a QUIC server offering ALPN h3 and returns its target.
func serveQUIC(t *testing.T, cfg *tls.Config, retry bool) target {
	t.Helper()
	cfg = cfg.Clone()
	cfg.MinVersion = tls.VersionTLS13
	if cfg.NextProtos == nil {
		cfg.NextProtos = []string{"h3"}
	}
	e, err := quic.Listen("udp", "127.0.0.1:0", &quic.Config{TLSConfig: cfg, RequireAddressValidation: retry})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // close without waiting for peers
	t.Cleanup(func() { e.Close(ctx) })
	go func() {
		for {
			if _, err := e.Accept(context.Background()); err != nil {
				return
			}
		}
	}()
	return target{host: "localhost", port: strconv.Itoa(int(e.LocalAddr().Port())), proto: "3"}
}

func TestParseHTTPVersions(t *testing.T) {
	for in, want := range map[string][]string{
		"":         nil,
		"3":        {"3"},
		"1,2,3":    {"1.1", "2", "3"},
		"3, 1.1,3": {"3", "1.1"},
	} {
		got, err := parseHTTPVersions(in)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("parseHTTPVersions(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"4", "h3", "1,", ",", "2.0"} {
		if _, err := parseHTTPVersions(bad); err == nil {
			t.Errorf("parseHTTPVersions(%q) accepted", bad)
		}
	}
}

func TestHTTPTargets(t *testing.T) {
	base := target{host: "example.com", port: "443"}
	if got := applyHTTP(base, nil); !slices.Equal(got, []target{base}) {
		t.Fatalf("no --http must leave targets untouched, got %v", got)
	}
	got := applyHTTP(target{host: "example.com", port: "443", network: "tcp6", tag: "v6"}, []string{"1.1", "3"})
	if len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	if got[0].String() != "example.com:443 [v6 h1]" || got[0].dialNetwork() != "tcp6" {
		t.Errorf("h1: %q on %s", got[0], got[0].dialNetwork())
	}
	if got[1].String() != "example.com:443 [v6 h3]" || got[1].dialNetwork() != "udp6" {
		t.Errorf("h3: %q on %s", got[1], got[1].dialNetwork())
	}
	if n := applyHTTP(base, []string{"3"})[0].dialNetwork(); n != "udp" {
		t.Errorf("h3 network = %s, want udp", n)
	}
}

func TestScanHTTPOverTCP(t *testing.T) {
	p := newPKI(t, time.Now().Add(time.Hour))
	certs := []tls.Certificate{p.leaf}
	both := &tls.Config{Certificates: certs, NextProtos: []string{"h2", "http/1.1"}}
	only1 := &tls.Config{Certificates: certs, NextProtos: []string{"http/1.1"}}
	noALPN := &tls.Config{Certificates: certs}
	for _, tc := range []struct {
		name, proto, alpn, errMatch string
		srv                         *tls.Config
	}{
		{"h2 server, h2", "2", "h2", "", both},
		{"h2 server, h1", "1.1", "http/1.1", "", both},
		{"h1 server, h1", "1.1", "http/1.1", "", only1},
		{"h1 server, h2", "2", "", "HTTP/2 not offered", only1},
		{"no ALPN, h1", "1.1", "", "", noALPN},
		{"no ALPN, h2", "2", "", "HTTP/2 not offered", noALPN},
		{"default unchanged", "", "h2", "", both},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tgt := serve(t, tc.srv)
			tgt.proto = tc.proto
			s := &scanner{timeout: 5 * time.Second, roots: p.pool}
			r := s.scan(context.Background(), tgt)
			if tc.errMatch != "" {
				if r.err == nil || !strings.Contains(r.summary(), tc.errMatch) {
					t.Fatalf("summary = %q, want error %q", r.summary(), tc.errMatch)
				}
				return
			}
			if r.err != nil || r.alpn != tc.alpn || !r.pq {
				t.Fatalf("err=%v alpn=%q pq=%v, want alpn %q and pq", r.err, r.alpn, r.pq, tc.alpn)
			}
		})
	}
}

func TestScanHTTP3(t *testing.T) {
	p := newPKI(t, time.Now().Add(time.Hour))
	certs := []tls.Certificate{p.leaf}
	for _, tc := range []struct {
		name   string
		groups []tls.CurveID
		pq     bool
		group  tls.CurveID
	}{
		{"default", nil, true, tls.X25519MLKEM768},
		{"ml-kem-1024 hybrid", []tls.CurveID{tls.SecP384r1MLKEM1024}, true, tls.SecP384r1MLKEM1024},
		{"classical", []tls.CurveID{tls.CurveP384}, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tgt := serveQUIC(t, &tls.Config{Certificates: certs, CurvePreferences: tc.groups}, false)
			s := &scanner{timeout: 5 * time.Second, roots: p.pool}
			r := s.scan(context.Background(), tgt)
			if r.err != nil {
				t.Fatalf("scan: %v", r.err)
			}
			if r.version != tls.VersionTLS13 || r.alpn != "h3" || r.pq != tc.pq || r.pqGroup != tc.group || r.certErr != nil {
				t.Errorf("version=%s alpn=%q pq=%v group=%s certErr=%v", versionName(r.version), r.alpn, r.pq, groupName(r.pqGroup), r.certErr)
			}
			if r.addr != "127.0.0.1" {
				t.Errorf("addr = %q", r.addr)
			}
			if p := r.extraProbe; !tc.pq && (p == nil || p.err != nil || p.accepted) {
				t.Errorf("extra group probe over QUIC = %+v, want a clean rejection", p)
			}
			if j := r.toJSON(); j.HTTPVersion != "3" || j.IPVersion != 4 {
				t.Errorf("json http_version=%q ip_version=%d", j.HTTPVersion, j.IPVersion)
			}
		})
	}
}

// The hand-built ClientHello probes must work inside QUIC Initial packets,
// including after a Retry.
func TestRawProbesOverQUIC(t *testing.T) {
	p := newPKI(t, time.Now().Add(time.Hour))
	ctx := context.Background()
	for _, retry := range []bool{false, true} {
		tgt := serveQUIC(t, &tls.Config{Certificates: []tls.Certificate{p.leaf}, CurvePreferences: []tls.CurveID{tls.CurveP384}}, retry)

		g, ok, err := groupProbe(ctx, tgt, []uint16{uint16(tls.CurveP384)}, 5*time.Second)
		if err != nil || !ok || g != uint16(tls.CurveP384) {
			t.Errorf("retry=%v groupProbe(P-384) = %#x, %v, %v", retry, g, ok, err)
		}
		_, ok, err = groupProbe(ctx, tgt, []uint16{uint16(groupMLKEM768)}, 5*time.Second)
		if err != nil || ok {
			t.Errorf("retry=%v groupProbe(MLKEM768) = %v, %v; want a clean refusal", retry, ok, err)
		}
		s, ok, err := suiteProbe(ctx, tgt, []uint16{suiteAES256GCM}, 5*time.Second)
		// suiteProbe sends an X25519 share, which this server answers with an HRR.
		if err != nil || !ok || s != suiteAES256GCM {
			t.Errorf("retry=%v suiteProbe = %#x, %v, %v", retry, s, ok, err)
		}
	}
}

func TestCNSAOverHTTP3(t *testing.T) {
	p := newPKI(t, time.Now().Add(time.Hour))
	tgt := serveQUIC(t, &tls.Config{Certificates: []tls.Certificate{p.leaf}, CurvePreferences: []tls.CurveID{tls.CurveP384}}, false)
	s := &scanner{timeout: 5 * time.Second, roots: p.pool, cnsa2: true}
	r := s.scan(context.Background(), tgt)
	if r.err != nil {
		t.Fatal(r.err)
	}
	got := map[string]grade{}
	for _, c := range r.cnsa2.checks {
		got[c.name] = c.g
	}
	// ver: QUIC is TLS 1.3 only. suite: Go also enables AES-128, so WARN.
	for name, want := range map[string]grade{"ver": gPass, "kex": gFail, "groups": gFail, "suite": gWarn} {
		if got[name] != want {
			t.Errorf("%s = %s, want %s (%+v)", name, got[name], want, r.cnsa2.checks)
		}
	}
	for _, c := range r.cnsa2.checks {
		if strings.Contains(c.note, "inconclusive") {
			t.Errorf("inconclusive over QUIC: %s: %s", c.name, c.note)
		}
	}
}

func TestECHOverHTTP3(t *testing.T) {
	p := newPKI(t, time.Now().Add(time.Hour))
	list, key := newECHKey(t, 3, "pn.example")
	stale, _ := newECHKey(t, 4, "pn.example")
	tgt := serveQUIC(t, &tls.Config{Certificates: []tls.Certificate{p.leaf}, EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{key}}, false)
	for want, l := range map[echStatus][]byte{echEnabled: list, echRejected: stale} {
		s := &scanner{timeout: 5 * time.Second, ech: true, dnsServers: []string{fakeDNS(t, l)}}
		if info := s.probeECH(context.Background(), tgt); info.status != want {
			t.Errorf("status = %v err=%v, want %v", info.status, info.err, want)
		}
	}
}

func TestScanHTTP3NoServer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0") // bound but silent
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	s := &scanner{timeout: time.Second}
	r := s.scan(context.Background(), target{host: "127.0.0.1", port: port, proto: "3"})
	if r.err == nil || !strings.Contains(r.summary(), "no QUIC response") {
		t.Fatalf("summary = %q", r.summary())
	}
}

// HTTP/3 needs the client to allow the server's three unidirectional streams;
// Google closes a connection whose ClientHello does not.
func TestQUICClientHelloAllowsHTTP3Streams(t *testing.T) {
	hs, err := clientHelloMessage("example.com", []uint16{suiteAES256GCM}, suiteProbeGroups, true, []byte{1, 2, 3, 4})
	if err != nil {
		t.Fatal(err)
	}
	// initial_max_streams_uni (0x09), length 1, value 3
	if !bytes.Contains(hs, []byte{0x09, 0x01, 0x03}) {
		t.Error("ClientHello transport parameters lack initial_max_streams_uni=3")
	}
}

// A QUIC close that is not a TLS alert says nothing about what was offered.
func TestQUICCloseIsInconclusive(t *testing.T) {
	x := &quicExchange{crypto: map[uint64][]byte{}}
	rep := x.frames([]byte{0x1c, 0x0a, 0x00, 0x00}) // PROTOCOL_VIOLATION
	if !rep.done || rep.alert || rep.err == nil || !inconclusive(rep.err) {
		t.Errorf("PROTOCOL_VIOLATION: %+v, want an inconclusive error", rep)
	}
	rep = x.frames([]byte{0x1c, 0x41, 0x28, 0x00, 0x00}) // CRYPTO_ERROR handshake_failure
	if !rep.done || !rep.alert || rep.err != nil {
		t.Errorf("CRYPTO_ERROR: %+v, want an alert", rep)
	}
}

// If the AES-128/ChaCha20 probe gets no answer, "only AES-256" is unproven.
func TestCNSASuiteSecondProbeTimeout(t *testing.T) {
	tgt := fakeHelloServer(t, nil, func(rec []byte) []byte {
		if bytes.Contains(rec, []byte{0x00, 0x02, 0x13, 0x02, 0x01, 0x00}) { // offers AES-256 only
			b := helloRetry(uint16(tls.CurveP384))
			b[5+4+2+32+1+1] = 0x02 // cipher suite 0x1302
			return b
		}
		return nil // silent
	})
	s := &scanner{timeout: time.Second}
	rep := &cnsaReport{profile: cnsa2}
	s.cnsaSuite(context.Background(), tgt, &result{version: tls.VersionTLS13}, rep)
	if len(rep.checks) != 1 || rep.checks[0].g != gWarn || !strings.Contains(rep.checks[0].note, "inconclusive") {
		t.Errorf("checks = %+v, want an inconclusive WARN", rep.checks)
	}
}

func TestQUICDialErrorClassification(t *testing.T) {
	for msg, want := range map[string]bool{
		`peer closed connection: PROTOCOL_VIOLATION: "x"`: true,
		`peer closed connection: CONNECTION_REFUSED: ""`:  true,
		`peer closed connection: CRYPTO_ERROR(40): "tls"`: false, // a refusal
		`tls: server selected an unsupported group`:       false,
	} {
		if got := inconclusive(classifyQUICError(errors.New(msg))); got != want {
			t.Errorf("%s: inconclusive = %v, want %v", msg, got, want)
		}
	}
}
