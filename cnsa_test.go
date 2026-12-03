package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// cnsaScan scans a local server under both profiles and returns each report.
func cnsaScan(t *testing.T, cfg *tls.Config, p pki) (v1, v2 *cnsaReport) {
	t.Helper()
	tgt := serve(t, cfg)
	s := &scanner{timeout: 5 * time.Second, roots: p.pool, cnsa1: true, cnsa2: true}
	r := s.scan(context.Background(), tgt)
	if r.err != nil {
		t.Fatalf("scan error: %v", r.err)
	}
	if r.cnsa1 == nil || r.cnsa2 == nil {
		t.Fatal("missing cnsa report")
	}
	return r.cnsa1, r.cnsa2
}

func want(t *testing.T, rep *cnsaReport, name string, g grade) {
	t.Helper()
	for _, k := range rep.checks {
		if k.name == name {
			if k.g != g {
				t.Errorf("%v %s = %s (%s), want %s", rep.profile, name, k.g, k.note, g)
			}
			return
		}
	}
	t.Errorf("no %s check in %v", name, rep.checks)
}

func wantAll(t *testing.T, rep *cnsaReport, ver, kex, groups, suite, cert grade) {
	t.Helper()
	want(t, rep, "ver", ver)
	want(t, rep, "kex", kex)
	want(t, rep, "groups", groups)
	want(t, rep, "suite", suite)
	want(t, rep, "cert", cert)
}

func p384PKI(t *testing.T) pki { return newPKICurve(t, elliptic.P384(), time.Now().Add(24*time.Hour)) }

// ML-KEM-1024 server with a P-384 cert. Go servers cannot restrict TLS 1.3
// suites, so suite is always WARN here.
func TestCNSAMLKEM1024Server(t *testing.T) {
	p := p384PKI(t)
	v1, v2 := cnsaScan(t, &tls.Config{
		Certificates:     []tls.Certificate{p.leaf},
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
	}, p)
	// CNSA 2.0: everything but the classical cert passes.
	wantAll(t, v2, gPass, gPass, gPass, gWarn, gWarn)
	if got := v2.short(); got != "WARN[suite,cert]" {
		t.Errorf("v2 short = %q", got)
	}
	// CNSA 1.0 requires classical ECDH P-384, which this server refuses.
	wantAll(t, v1, gPass, gFail, gPass, gWarn, gPass)
}

func TestCNSAClassicalP384Server(t *testing.T) {
	p := p384PKI(t)
	v1, v2 := cnsaScan(t, &tls.Config{
		Certificates:     []tls.Certificate{p.leaf},
		CurvePreferences: []tls.CurveID{tls.CurveP384},
	}, p)
	wantAll(t, v1, gPass, gPass, gPass, gWarn, gPass)
	// CNSA 2.0 rejects classical key exchange and non-PQC defaults.
	wantAll(t, v2, gPass, gFail, gFail, gWarn, gWarn)
}

func TestCNSAWeakKexAndP256Cert(t *testing.T) {
	p := newPKI(t, time.Now().Add(24*time.Hour)) // P-256 cert
	v1, v2 := cnsaScan(t, &tls.Config{
		Certificates:     []tls.Certificate{p.leaf},
		CurvePreferences: []tls.CurveID{tls.X25519},
	}, p)
	for _, rep := range []*cnsaReport{v1, v2} {
		want(t, rep, "kex", gFail)
		want(t, rep, "groups", gFail)
		want(t, rep, "cert", gFail)
		if got := rep.short(); got != "FAIL[kex,groups,cert]" {
			t.Errorf("%v short = %q", rep.profile, got)
		}
	}
}

func TestCNSAKex768OnlyFails(t *testing.T) {
	p := p384PKI(t)
	v1, v2 := cnsaScan(t, &tls.Config{
		Certificates:     []tls.Certificate{p.leaf},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}, p)
	want(t, v2, "kex", gFail)
	want(t, v1, "kex", gFail)
	for _, k := range v2.checks {
		if k.name == "kex" && !strings.Contains(k.note, "ML-KEM-768") {
			t.Errorf("note should mention ML-KEM-768: %q", k.note)
		}
	}
}

func TestCNSATLS12(t *testing.T) {
	p := p384PKI(t)
	v1, v2 := cnsaScan(t, &tls.Config{
		Certificates:     []tls.Certificate{p.leaf},
		MaxVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.CurveP384},
		CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
	}, p)
	// A CNSA 1.0 TLS 1.2 server passes CNSA 1.0 completely...
	wantAll(t, v1, gPass, gPass, gPass, gPass, gPass)
	if got := v1.short(); got != "PASS" {
		t.Errorf("v1 short = %q", got)
	}
	// ...and fails CNSA 2.0 (TLS 1.3 and ML-KEM-1024 required).
	wantAll(t, v2, gFail, gFail, gFail, gPass, gWarn)
}

func TestCNSATLS12AES128Fails(t *testing.T) {
	p := p384PKI(t)
	v1, v2 := cnsaScan(t, &tls.Config{
		Certificates: []tls.Certificate{p.leaf},
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
	}, p)
	want(t, v1, "suite", gFail)
	want(t, v2, "suite", gFail)
}

// Go 1.27 servers cannot speak TLS 1.0/1.1, so use openssl s_server for this.
func TestCNSALegacyTLSAccepted(t *testing.T) {
	ossl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	p := newPKICurve(t, elliptic.P384(), time.Now().Add(24*time.Hour))
	dir := t.TempDir()
	keyDER, _ := x509.MarshalPKCS8PrivateKey(p.leaf.PrivateKey)
	os.WriteFile(filepath.Join(dir, "k.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
	os.WriteFile(filepath.Join(dir, "c.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.leaf.Certificate[0]}), 0o600)

	l, _ := net.Listen("tcp", "127.0.0.1:0")
	_, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	cmd := exec.Command(ossl, "s_server", "-accept", "127.0.0.1:"+port, "-cert", filepath.Join(dir, "c.pem"),
		"-key", filepath.Join(dir, "k.pem"), "-min_protocol", "TLSv1", "-cipher", "ALL:@SECLEVEL=0", "-quiet")
	if err := cmd.Start(); err != nil {
		t.Skip("cannot start openssl s_server:", err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for i := 0; i < 50; i++ { // wait until it listens
		if c, err := net.Dial("tcp", "127.0.0.1:"+port); err == nil {
			c.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	s := &scanner{timeout: 5 * time.Second, roots: p.pool, cnsa1: true, cnsa2: true}
	r := s.scan(context.Background(), target{host: "localhost", port: port})
	if r.err != nil {
		t.Fatalf("scan: %v", r.err)
	}
	want(t, r.cnsa1, "ver", gFail)
	want(t, r.cnsa2, "ver", gFail)
}

func TestSuiteProbeAlert(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		c.Read(buf)
		c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}) // fatal handshake_failure
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	_, ok, err := suiteProbe(context.Background(), target{host: "127.0.0.1", port: port}, []uint16{suiteAES256GCM}, 3*time.Second)
	if err != nil || ok {
		t.Fatalf("alert should be a clean rejection, got ok=%v err=%v", ok, err)
	}
}

func TestSuiteProbeAcceptsAES256(t *testing.T) {
	p := newPKI(t, time.Now().Add(24*time.Hour))
	tgt := serve(t, &tls.Config{Certificates: []tls.Certificate{p.leaf}})
	got, ok, err := suiteProbe(context.Background(), tgt, []uint16{suiteAES256GCM}, 3*time.Second)
	if err != nil || !ok || got != suiteAES256GCM {
		t.Fatalf("got=%#x ok=%v err=%v", got, ok, err)
	}
}

func TestGradeKey(t *testing.T) {
	rsa1024, _ := rsa.GenerateKey(rand.Reader, 1024)
	rsa2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsa3072, _ := rsa.GenerateKey(rand.Reader, 3072)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	for _, tc := range []struct {
		name   string
		key    any
		v1, v2 grade
	}{
		{"rsa1024", &rsa1024.PublicKey, gFail, gFail},
		{"rsa2048", &rsa2048.PublicKey, gWarn, gFail},
		{"rsa3072", &rsa3072.PublicKey, gPass, gWarn},
		{"p256", &p256.PublicKey, gFail, gFail},
		{"p384", &p384.PublicKey, gPass, gWarn},
		{"p521", &p521.PublicKey, gWarn, gWarn},
		{"ed25519", edPub, gFail, gFail},
	} {
		if g, note := gradeKey(tc.key, cnsa1); g != tc.v1 {
			t.Errorf("v1 %s: %s (%s), want %s", tc.name, g, note, tc.v1)
		}
		if g, note := gradeKey(tc.key, cnsa2); g != tc.v2 {
			t.Errorf("v2 %s: %s (%s), want %s", tc.name, g, note, tc.v2)
		}
	}
}

func TestGradeSig(t *testing.T) {
	for _, tc := range []struct {
		alg    x509.SignatureAlgorithm
		v1, v2 grade
	}{
		{x509.ECDSAWithSHA384, gPass, gPass},
		{x509.SHA384WithRSA, gPass, gPass},
		{x509.ECDSAWithSHA512, gWarn, gPass},
		{x509.MLDSA87, gWarn, gPass},
		{x509.ECDSAWithSHA256, gFail, gFail},
		{x509.SHA1WithRSA, gFail, gFail},
	} {
		if g, n := gradeSig(tc.alg, cnsa1); g != tc.v1 {
			t.Errorf("v1 %v: %s (%s), want %s", tc.alg, g, n, tc.v1)
		}
		if g, n := gradeSig(tc.alg, cnsa2); g != tc.v2 {
			t.Errorf("v2 %v: %s (%s), want %s", tc.alg, g, n, tc.v2)
		}
	}
}
