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

func cnsaScan(t *testing.T, cfg *tls.Config, p pki) *cnsaReport {
	t.Helper()
	tgt := serve(t, cfg)
	s := &scanner{timeout: 5 * time.Second, roots: p.pool, cnsa: true}
	r := s.scan(context.Background(), tgt)
	if r.err != nil {
		t.Fatalf("scan error: %v", r.err)
	}
	if r.cnsa == nil {
		t.Fatal("no cnsa report")
	}
	return r.cnsa
}

func want(t *testing.T, rep *cnsaReport, name string, g grade) {
	t.Helper()
	for _, k := range rep.checks {
		if k.name == name {
			if k.g != g {
				t.Errorf("%s = %s (%s), want %s", name, k.g, k.note, g)
			}
			return
		}
	}
	t.Errorf("no %s check in %v", name, rep.checks)
}

func TestCNSAFullyApprovedKex(t *testing.T) {
	p := newPKICurve(t, elliptic.P384(), time.Now().Add(24*time.Hour))
	rep := cnsaScan(t, &tls.Config{
		Certificates:     []tls.Certificate{p.leaf},
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
	}, p)
	want(t, rep, "ver", gPass)
	want(t, rep, "kex", gPass)
	want(t, rep, "groups", gPass)
	want(t, rep, "cert", gPass)
	want(t, rep, "suite", gWarn) // Go servers cannot restrict TLS 1.3 suites
	if got := rep.short(); got != "WARN[suite]" {
		t.Errorf("short = %q, want WARN[suite]", got)
	}
}

func TestCNSAWeakKexAndP256Cert(t *testing.T) {
	p := newPKI(t, time.Now().Add(24*time.Hour)) // P-256 cert
	rep := cnsaScan(t, &tls.Config{
		Certificates:     []tls.Certificate{p.leaf},
		CurvePreferences: []tls.CurveID{tls.X25519},
	}, p)
	want(t, rep, "kex", gFail)
	want(t, rep, "groups", gFail)
	want(t, rep, "cert", gFail)
	if got := rep.short(); got != "FAIL[kex,groups,cert]" {
		t.Errorf("short = %q", got)
	}
}

func TestCNSAKex768OnlyFails(t *testing.T) {
	p := newPKICurve(t, elliptic.P384(), time.Now().Add(24*time.Hour))
	rep := cnsaScan(t, &tls.Config{
		Certificates:     []tls.Certificate{p.leaf},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}, p)
	want(t, rep, "kex", gFail)
	for _, k := range rep.checks {
		if k.name == "kex" && !strings.Contains(k.note, "ML-KEM-768") {
			t.Errorf("note should mention ML-KEM-768: %q", k.note)
		}
	}
}

func TestCNSAClassicalP384Warns(t *testing.T) {
	p := newPKICurve(t, elliptic.P384(), time.Now().Add(24*time.Hour))
	rep := cnsaScan(t, &tls.Config{
		Certificates:     []tls.Certificate{p.leaf},
		CurvePreferences: []tls.CurveID{tls.CurveP384},
	}, p)
	want(t, rep, "kex", gWarn)
	want(t, rep, "groups", gPass)
}

func TestCNSATLS12CNSA1Suite(t *testing.T) {
	p := newPKICurve(t, elliptic.P384(), time.Now().Add(24*time.Hour))
	rep := cnsaScan(t, &tls.Config{
		Certificates:     []tls.Certificate{p.leaf},
		MaxVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.CurveP384},
		CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
	}, p)
	want(t, rep, "ver", gWarn)
	want(t, rep, "suite", gPass)
	want(t, rep, "kex", gWarn)
	want(t, rep, "cert", gPass)
}

func TestCNSATLS12AES128Fails(t *testing.T) {
	p := newPKICurve(t, elliptic.P384(), time.Now().Add(24*time.Hour))
	rep := cnsaScan(t, &tls.Config{
		Certificates: []tls.Certificate{p.leaf},
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
	}, p)
	want(t, rep, "suite", gFail)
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
	s := &scanner{timeout: 5 * time.Second, roots: p.pool, cnsa: true}
	r := s.scan(context.Background(), target{"localhost", port})
	if r.err != nil {
		t.Fatalf("scan: %v", r.err)
	}
	want(t, r.cnsa, "ver", gFail)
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
	_, ok, err := suiteProbe(context.Background(), target{"127.0.0.1", port}, []uint16{suiteAES256GCM}, 3*time.Second)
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
		name string
		key  any
		want grade
	}{
		{"rsa1024", &rsa1024.PublicKey, gFail},
		{"rsa2048", &rsa2048.PublicKey, gWarn},
		{"rsa3072", &rsa3072.PublicKey, gPass},
		{"p256", &p256.PublicKey, gFail},
		{"p384", &p384.PublicKey, gPass},
		{"p521", &p521.PublicKey, gPass},
		{"ed25519", edPub, gFail},
	} {
		if g, note := gradeKey(tc.key); g != tc.want {
			t.Errorf("%s: %s (%s), want %s", tc.name, g, note, tc.want)
		}
	}
}
