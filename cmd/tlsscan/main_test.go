package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type pki struct {
	caCert *x509.Certificate
	pool   *x509.CertPool
	leaf   tls.Certificate
}

func newPKI(t *testing.T, notAfter time.Time) pki {
	t.Helper()
	return newPKICurve(t, elliptic.P256(), notAfter)
}

func newPKICurve(t *testing.T, curve elliptic.Curve, notAfter time.Time) pki {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(curve, rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)

	key, _ := ecdsa.GenerateKey(curve, rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pki{ca, pool, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}
}

// serve starts a TLS server with cfg and returns its target.
func serve(t *testing.T, cfg *tls.Config) target {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { // complete the handshake, then close
				c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return target{host: "localhost", port: port}
}

func TestScan(t *testing.T) {
	good := newPKI(t, time.Now().Add(24*time.Hour))
	expired := newPKI(t, time.Now().Add(-time.Hour))

	tests := []struct {
		name      string
		srv       *tls.Config
		roots     *x509.CertPool
		version   uint16
		pq        bool
		certOK    bool
		certMatch string
	}{
		{"tls13 pq default", &tls.Config{Certificates: []tls.Certificate{good.leaf}}, good.pool, tls.VersionTLS13, true, true, ""},
		{"tls13 classical only", &tls.Config{Certificates: []tls.Certificate{good.leaf}, CurvePreferences: []tls.CurveID{tls.X25519}}, good.pool, tls.VersionTLS13, false, true, ""},
		{"tls12 only", &tls.Config{Certificates: []tls.Certificate{good.leaf}, MaxVersion: tls.VersionTLS12}, good.pool, tls.VersionTLS12, false, true, ""},
		{"untrusted issuer", &tls.Config{Certificates: []tls.Certificate{good.leaf}}, x509.NewCertPool(), tls.VersionTLS13, true, false, "untrusted issuer"},
		{"expired cert", &tls.Config{Certificates: []tls.Certificate{expired.leaf}}, expired.pool, tls.VersionTLS13, true, false, "expired"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tgt := serve(t, tc.srv)
			s := &scanner{timeout: 5 * time.Second, roots: tc.roots}
			r := s.scan(context.Background(), tgt)
			if r.err != nil {
				t.Fatalf("scan error: %v", r.err)
			}
			if r.version != tc.version {
				t.Errorf("version = %s, want %s", versionName(r.version), versionName(tc.version))
			}
			if r.pq != tc.pq {
				t.Errorf("pq = %v, want %v", r.pq, tc.pq)
			}
			if (r.certErr == nil) != tc.certOK {
				t.Errorf("certErr = %v, want ok=%v", r.certErr, tc.certOK)
			}
			if tc.certMatch != "" && !strings.Contains(r.summary(), tc.certMatch) {
				t.Errorf("summary %q missing %q", r.summary(), tc.certMatch)
			}
			if strings.Count(r.summary(), "\n") != 0 {
				t.Errorf("summary must be a single line: %q", r.summary())
			}
		})
	}
}

func TestScanConnectionRefused(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	_, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	s := &scanner{timeout: 2 * time.Second}
	r := s.scan(context.Background(), target{host: "127.0.0.1", port: port})
	if r.err == nil || !strings.Contains(r.summary(), "ERROR") {
		t.Fatalf("want ERROR line, got %q", r.summary())
	}
}

func TestParseHosts(t *testing.T) {
	p := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(p, []byte("# c\n\nexample.com\nfoo.org:8443 # trailing\nhttps://bar.net/\n[::1]:444\n"), 0o644)
	f, _ := os.Open(p)
	defer f.Close()
	got, err := parseHosts(f, "443")
	if err != nil {
		t.Fatal(err)
	}
	want := []target{{host: "example.com", port: "443"}, {host: "foo.org", port: "8443"}, {host: "bar.net", port: "443"}, {host: "::1", port: "444"}}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("[%d] got %v want %v", i, got[i], want[i])
		}
	}
}

func TestLoadRootsSystem(t *testing.T) {
	// The OS store must load without -CAfile; on Windows and macOS Go's
	// system pool reports no Subjects, which used to be mistaken for empty.
	roots, err := loadRoots("")
	if err != nil {
		t.Fatalf("loadRoots(\"\"): %v", err)
	}
	if roots != nil {
		t.Fatal("loadRoots(\"\") should return nil roots (use the OS verifier)")
	}
	for goos, want := range map[string]bool{"windows": true, "darwin": true, "ios": true, "linux": false, "freebsd": false} {
		if got := platformVerifier(goos); got != want {
			t.Errorf("platformVerifier(%q) = %v, want %v", goos, got, want)
		}
	}
}

func TestLoadRootsBadFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bad.pem")
	os.WriteFile(p, []byte("not pem"), 0o644)
	if _, err := loadRoots(p); err == nil {
		t.Fatal("want error for non-PEM CAfile")
	}
	if _, err := loadRoots(filepath.Join(t.TempDir(), "missing.pem")); err == nil {
		t.Fatal("want error for missing CAfile")
	}
}
