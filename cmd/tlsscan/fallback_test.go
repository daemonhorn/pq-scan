package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// refusingGo is a server like test.openquantumsafe.org's ML-DSA ports: it
// answers a ClientHello carrying signature_algorithms_cert (Go's, but not the
// hand-built probes') with handshake_failure.
func refusingGo(t *testing.T, groups ...tls.CurveID) *tls.Config {
	t.Helper()
	return refuseGo(newPKI(t, time.Now().Add(time.Hour)), groups...)
}

func refuseGo(p pki, groups ...tls.CurveID) *tls.Config {
	cfg := &tls.Config{Certificates: []tls.Certificate{p.leaf}, CurvePreferences: groups, NextProtos: []string{"h3", "h2", "http/1.1"}}
	cfg.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		if !slices.Contains(chi.Extensions, 50) {
			return nil, nil
		}
		c := cfg.Clone()
		c.GetConfigForClient = nil
		c.CurvePreferences = []tls.CurveID{0x4a4a} // nothing in common
		return c, nil
	}
	return cfg
}

// newPKISigned is newPKI with CA and leaf keys from newKey.
func newPKISigned(t *testing.T, newKey func() (crypto.Signer, error)) pki {
	t.Helper()
	caKey, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pki{ca, pool, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}
}

func mldsa87Key() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA87()) }
func rsaKey() (crypto.Signer, error)     { return rsa.GenerateKey(rand.Reader, 3072) }
func edKey() (crypto.Signer, error) {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	return k, err
}

// Over TCP the certificate is read with tlsscan's own handshake.
func TestFallbackReadsCertificate(t *testing.T) {
	ec := newPKI(t, time.Now().Add(time.Hour))
	ml := newPKISigned(t, mldsa87Key)
	for _, tc := range []struct {
		name  string
		pki   pki
		group tls.CurveID
		pq    string
	}{
		{"mlkem1024", ml, tls.MLKEM1024, "PQ=yes (MLKEM1024)"},
		{"p384 hybrid", ml, tls.SecP384r1MLKEM1024, "PQ=yes (SecP384r1MLKEM1024)"},
		{"x25519 hybrid", ec, tls.X25519MLKEM768, "PQ=yes (X25519MLKEM768)"},
		{"p256 hybrid", ec, tls.SecP256r1MLKEM768, "PQ=yes (SecP256r1MLKEM768)"},
		{"classical p384", ec, tls.CurveP384, "PQ=no"},
		{"classical x25519", ec, tls.X25519, "PQ=no"},
		{"rsa-pss proof", newPKISigned(t, rsaKey), tls.MLKEM1024, "PQ=yes"},
		{"ed25519 proof", newPKISigned(t, edKey), tls.MLKEM1024, "PQ=yes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tgt := serve(t, refuseGo(tc.pki, tc.group))
			s := &scanner{timeout: 5 * time.Second, roots: tc.pki.pool}
			r := s.scan(context.Background(), tgt)
			line := r.summary()
			if r.err != nil || !strings.Contains(line, "CERT=ok") || !strings.Contains(line, tc.pq) {
				t.Fatalf("summary = %q\n%s", line, r.verbose())
			}
			if r.alpn != "h2" || len(r.certChain) != 1 || len(r.verifiedChain) != 2 {
				t.Errorf("alpn=%q sent=%d verified=%d", r.alpn, len(r.certChain), len(r.verifiedChain))
			}
			v := r.verbose()
			for _, want := range []string{"handshake failure", "tlsscan's own TLS 1.3 handshake", "cert subject:  CN=localhost", "cert verified: yes"} {
				if !strings.Contains(v, want) {
					t.Errorf("verbose lacks %q:\n%s", want, v)
				}
			}
			j := r.toJSON()
			if !j.HandshakeIncomplete || j.CertWarning != "" || j.Cert == nil || !j.Cert.Valid || j.ALPN != "h2" {
				t.Errorf("json = %+v cert=%+v", j, j.Cert)
			}
		})
	}
}

// A certificate read this way is judged like any other.
func TestFallbackUntrustedCertificate(t *testing.T) {
	s := &scanner{timeout: 5 * time.Second, roots: x509.NewCertPool()}
	r := s.scan(context.Background(), serve(t, refusingGo(t, tls.MLKEM1024)))
	if !strings.Contains(r.summary(), "CERT=INVALID (untrusted issuer)") {
		t.Errorf("summary = %q", r.summary())
	}
}

// The server must prove it holds the certificate's key (CertificateVerify).
func TestFallbackWrongKey(t *testing.T) {
	p := newPKI(t, time.Now().Add(time.Hour))
	other := newPKI(t, time.Now().Add(time.Hour))
	p.leaf.PrivateKey = other.leaf.PrivateKey
	s := &scanner{timeout: 5 * time.Second, roots: p.pool}
	r := s.scan(context.Background(), serve(t, refuseGo(p, tls.MLKEM1024)))
	if !strings.Contains(r.summary(), "CERT=INVALID") || !strings.Contains(r.summary(), "did not prove") || r.verifiedChain != nil {
		t.Errorf("summary = %q", r.summary())
	}
}

func TestServerFlightCipherSuites(t *testing.T) {
	p := newPKI(t, time.Now().Add(time.Hour))
	tgt := serve(t, refuseGo(p, tls.SecP384r1MLKEM1024))
	for _, suite := range []uint16{suiteAES128GCM, suiteAES256GCM, suiteChaCha20} {
		f, err := readServerFlight(context.Background(), tgt, tls.SecP384r1MLKEM1024, []uint16{suite}, 5*time.Second)
		if err != nil || f.suite != suite || len(f.chain) != 1 || f.proofErr != nil {
			t.Errorf("suite %#04x: %+v, %v", suite, f, err)
		}
	}
}

// With --http the ALPN answer is read too, so the version can be confirmed.
func TestFallbackHTTPVersion(t *testing.T) {
	p := newPKI(t, time.Now().Add(time.Hour))
	cfg := refuseGo(p, tls.MLKEM1024)
	cfg.NextProtos = []string{"http/1.1"}
	tgt := serve(t, cfg)
	s := &scanner{timeout: 5 * time.Second, roots: p.pool}

	tgt.proto = "2"
	if line := s.scan(context.Background(), tgt).summary(); !strings.Contains(line, "HTTP/2 not offered") {
		t.Errorf("h2: %q", line)
	}
	tgt.proto = "1.1"
	line := s.scan(context.Background(), tgt).summary()
	if !strings.Contains(line, "CERT=ok") || strings.Contains(line, "ALPN=unconfirmed") {
		t.Errorf("h1: %q", line)
	}
}

// QUIC, and groups tlsscan cannot compute, leave the certificate unread.
func TestFallbackCertificateNotRead(t *testing.T) {
	const warn = "CERT=WARN (not checked: Go cannot complete the handshake)"
	s := &scanner{timeout: 5 * time.Second, cnsa2: true}
	for name, tgt := range map[string]target{
		"quic":                 serveQUIC(t, refusingGo(t, tls.MLKEM1024), false),
		"group not computable": hrrServer(t, uint16(groupMLKEM512), nil),
		"server only retries":  hrrServer(t, uint16(groupMLKEM768), nil),
	} {
		r := s.scan(context.Background(), tgt)
		if r.err != nil || !strings.Contains(r.summary(), warn) || strings.Contains(r.summary(), "CERT=ok") {
			t.Errorf("%s: summary = %q", name, r.summary())
			continue
		}
		if got := strings.Contains(r.summary(), "ALPN=unconfirmed"); got != (name == "quic") {
			t.Errorf("%s: ALPN=unconfirmed present = %v", name, got)
		}
		if j := r.toJSON(); !j.HandshakeIncomplete || j.CertWarning == "" || j.Cert != nil {
			t.Errorf("%s: json = %+v", name, j)
		}
		if !strings.Contains(r.verbose(), "reason:") {
			t.Errorf("%s: verbose gives no reason:\n%s", name, r.verbose())
		}
		if last := r.cnsa2.checks[len(r.cnsa2.checks)-1]; last.name != "cert" || last.g != gWarn {
			t.Errorf("%s: cert check = %+v", name, last)
		}
	}
}

// Every Go handshake is refused here, so the CNSA checks must not read that as
// "group rejected".
func TestFallbackCNSA(t *testing.T) {
	scan := func(groups ...tls.CurveID) (v1, v2 *cnsaReport) {
		s := &scanner{timeout: 5 * time.Second, cnsa1: true, cnsa2: true}
		r := s.scan(context.Background(), serve(t, refusingGo(t, groups...)))
		if r.err != nil {
			t.Fatal(r.err)
		}
		return r.cnsa1, r.cnsa2
	}
	_, v2 := scan(tls.MLKEM1024)
	// ver, kex, groups, suite (Go also enables AES-128), cert (P-256, as read)
	wantAll(t, v2, gPass, gPass, gPass, gWarn, gFail)

	v1, v2 := scan(tls.CurveP384, tls.X25519, tls.X25519MLKEM768)
	wantAll(t, v1, gPass, gPass, gFail, gWarn, gFail)
	wantAll(t, v2, gPass, gFail, gFail, gWarn, gFail)

	ml := newPKISigned(t, mldsa87Key)
	s := &scanner{timeout: 5 * time.Second, roots: ml.pool, cnsa2: true}
	r := s.scan(context.Background(), serve(t, refuseGo(ml, tls.MLKEM1024)))
	wantAll(t, r.cnsa2, gPass, gPass, gPass, gWarn, gPass)
}

// An OpenSSL server with an ML-DSA-87 chain refuses Go on its own, and
// -max_send_frag splits its flight over many records.
func TestFallbackAgainstOpenSSL(t *testing.T) {
	// kex, groups: ML-KEM-1024 passes, ML-KEM-768 does not.
	for group, g := range map[string]grade{"MLKEM1024": gPass, "MLKEM768": gFail} {
		t.Run(group, func(t *testing.T) { openSSLRefusingGo(t, group, g) })
	}
}

func openSSLRefusingGo(t *testing.T, group string, kex grade) {
	var major, minor int
	out, err := exec.Command("openssl", "version").Output()
	if err == nil {
		_, err = fmt.Sscanf(string(out), "OpenSSL %d.%d", &major, &minor)
	}
	if err != nil || major < 3 || major == 3 && minor < 5 {
		t.Skip("needs OpenSSL 3.5 or newer")
	}
	p := newPKISigned(t, mldsa87Key)
	dir := t.TempDir()
	keyDER, err := x509.MarshalPKCS8PrivateKey(p.leaf.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.leaf.Certificate[0]}), 0o600)
	os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	cmd := exec.Command("openssl", "s_server", "-accept", addr, "-cert", cert, "-key", key, "-tls1_3",
		"-groups", group, "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-max_send_frag", "512", "-www")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	_, port, _ := net.SplitHostPort(addr)
	for i := 0; ; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		} else if i > 100 {
			t.Skip("openssl s_server did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}

	s := &scanner{timeout: 5 * time.Second, roots: p.pool, cnsa2: true}
	r := s.scan(context.Background(), target{host: "localhost", port: port, network: "tcp4"})
	if r.goErr == nil {
		t.Fatalf("expected OpenSSL to refuse Go: %q", r.summary())
	}
	if !strings.Contains(r.summary(), "PQ=yes ("+group+")") || !strings.Contains(r.summary(), "CERT=ok") {
		t.Fatalf("summary = %q\n%s", r.summary(), r.verbose())
	}
	// suite and the ML-DSA-87 chain pass.
	wantAll(t, r.cnsa2, gPass, kex, kex, gPass, gPass)
}

// A server whose only group Go cannot offer also refuses Go's handshake.
func TestFallbackGroupGoCannotOffer(t *testing.T) {
	s := &scanner{timeout: 5 * time.Second}
	r := s.scan(context.Background(), hrrServer(t, uint16(groupMLKEM768), nil))
	if r.err != nil || !r.pq || r.pqGroup != groupMLKEM768 || r.cipher != "TLS_AES_128_GCM_SHA256" {
		t.Errorf("summary = %q cipher=%q", r.summary(), r.cipher)
	}
}

// No TLS 1.3 answer to the hand-built hellos either: still an error.
func TestNoFallbackWhenNothingAnswers(t *testing.T) {
	s := &scanner{timeout: 5 * time.Second}
	r := s.scan(context.Background(), hrrServer(t, 0x4a4a, nil))
	if r.err == nil || !strings.Contains(r.summary(), "ERROR remote error: tls: handshake failure") {
		t.Errorf("summary = %q", r.summary())
	}
}

// An unverified chain usually stops short of the root; its last certificate is
// then an intermediate.
func TestCNSACertLabelsLastIntermediate(t *testing.T) {
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	issue := func(cn string, alg x509.SignatureAlgorithm, pub *ecdsa.PrivateKey, parent *x509.Certificate, by *ecdsa.PrivateKey) *x509.Certificate {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: cn}, SignatureAlgorithm: alg,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: cn != "leaf", BasicConstraintsValid: true}
		if parent == nil {
			parent = tmpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &pub.PublicKey, by)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	rootKey, interKey, leafKey := key(), key(), key()
	root := issue("root", x509.ECDSAWithSHA384, rootKey, nil, rootKey)
	inter := issue("inter", x509.ECDSAWithSHA256, interKey, root, rootKey) // the weak signature
	leaf := issue("leaf", x509.ECDSAWithSHA384, leafKey, inter, interKey)
	rep := &cnsaReport{profile: cnsa1}
	cnsaCert(&result{certChain: []*x509.Certificate{leaf, inter}}, rep)
	if c := rep.checks[0]; c.g != gFail || !strings.HasPrefix(c.note, "intermediate signature:") {
		t.Errorf("cert check = %+v", c)
	}
}
