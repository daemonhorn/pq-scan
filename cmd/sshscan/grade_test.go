package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func fakeInit(kex ...string) *kexInit {
	return &kexInit{Kex: kex, HostKey: []string{"ecdsa-sha2-nistp384"},
		EncC2S: []string{"aes256-gcm@openssh.com"}, EncS2C: []string{"aes256-gcm@openssh.com"},
		MacC2S: []string{"hmac-sha2-512"}, MacS2C: []string{"hmac-sha2-512"}}
}

// OpenSSH cannot be configured with ML-KEM-1024 or ML-DSA yet, so grade
// synthetic server descriptions directly.
func TestGradeMLKEM1024(t *testing.T) {
	res := &probeResult{banner: "SSH-2.0-x", init: fakeInit("mlkem1024nistp384-sha384", "ext-info-s", "kex-strict-s-v00@openssh.com")}
	r2 := gradeServer(res, 2)
	want(t, r2, "kex", gPass)
	want(t, r2, "kexweak", gPass) // pseudo-algorithms are not weak methods
	// CNSA 1.0 ignores PQ methods but then has no ECDH P-384 to rely on.
	r1 := gradeServer(res, 1)
	want(t, r1, "kex", gFail)
	want(t, r1, "kexweak", gPass)
}

func TestGradeMLKEM1024WithClassicalExtras(t *testing.T) {
	res := &probeResult{banner: "SSH-2.0-x", init: fakeInit("mlkem1024nistp384-sha384", "ecdh-sha2-nistp384")}
	want(t, gradeServer(res, 2), "kex", gPass)
	want(t, gradeServer(res, 2), "kexweak", gFail) // classical left enabled
	want(t, gradeServer(res, 1), "kex", gPass)
}

func TestGradeMLDSAHostKey(t *testing.T) {
	for _, tc := range []struct {
		alg    string
		v1, v2 grade
	}{
		{"ssh-mldsa87", gWarn, gPass}, {"ssh-mldsa65", gFail, gFail},
		{"ecdsa-sha2-nistp384", gPass, gWarn}, {"ecdsa-sha2-nistp384-cert-v01@openssh.com", gPass, gWarn},
		{"ecdsa-sha2-nistp521", gWarn, gWarn}, {"ecdsa-sha2-nistp256", gFail, gFail},
		{"ssh-ed25519", gFail, gFail}, {"sk-ssh-ed25519@openssh.com", gFail, gFail}, {"ssh-dss", gFail, gFail},
		{"ssh-rsa", gFail, gFail}, {"rsa-sha2-256", gFail, gFail},
		// draft-sfluhrer-ssh-mldsa / x/crypto/ssh names, with their certificates
		{"ssh-mldsa-87", gWarn, gPass}, {"ssh-mldsa-65", gFail, gFail}, {"ssh-mldsa-44", gFail, gFail},
		{"ssh-mldsa-87-cert-v01@golang.org", gWarn, gPass}, {"ssh-mldsa-44-cert-v01@golang.org", gFail, gFail},
		{"ml-dsa-87", gWarn, gPass},
		// draft-ietf-sshm-composite-sigs: composites are PQ but not the profile's ssh-mldsa-87
		{"ssh-mldsa87-p384", gWarn, gWarn}, {"ssh-mldsa87-p384-cert", gWarn, gWarn},
		{"ssh-mldsa44-ed25519", gFail, gFail}, {"ssh-mldsa44-ed25519-cert", gFail, gFail},
		{"ssh-mldsa44-ed25519@openssh.com", gFail, gFail},
		// Open Quantum Safe fork: the classical algorithm comes first. Only pure ML-DSA-87 passes.
		{"ssh-ecdsa-nistp521-mldsa-87", gWarn, gWarn}, {"ssh-ecdsa-nistp521-mldsa-87-cert-v01@openssh.com", gWarn, gWarn},
		{"ssh-ecdsa-nistp384-mldsa-65", gFail, gFail}, {"ssh-ecdsa-nistp256-mldsa-44", gFail, gFail},
		{"ssh-rsa3072-mldsa-44", gFail, gFail},
	} {
		if g, n := gradeHostKey(tc.alg, 0, 1); g != tc.v1 {
			t.Errorf("v1 %s = %s (%s), want %s", tc.alg, g, n, tc.v1)
		}
		if g, n := gradeHostKey(tc.alg, 0, 2); g != tc.v2 {
			t.Errorf("v2 %s = %s (%s), want %s", tc.alg, g, n, tc.v2)
		}
	}
}

func TestGradeMLDSANotes(t *testing.T) {
	// A composite with Ed25519 must be reported as ML-DSA-44, not as EdDSA.
	if _, n := gradeHostKey("ssh-mldsa44-ed25519", 0, 2); !strings.Contains(n, "ML-DSA-44") {
		t.Errorf("ssh-mldsa44-ed25519 note = %q", n)
	}
	if _, n := gradeHostKey("ssh-mldsa87-p384", 0, 2); !strings.Contains(n, "composite") {
		t.Errorf("ssh-mldsa87-p384 note = %q", n)
	}
	if _, n := gradeHostKey("ssh-ecdsa-nistp521-mldsa-87", 0, 2); !strings.Contains(n, "composite") || !strings.Contains(n, "ecdsa-nistp521") {
		t.Errorf("ssh-ecdsa-nistp521-mldsa-87 note = %q", n)
	}
	for base, want := range map[string]string{
		"ecdsa-sha2-nistp384-cert-v01@openssh.com": "ecdsa-sha2-nistp384",
		"ssh-mldsa-87-cert-v01@golang.org":         "ssh-mldsa-87",
		"ssh-mldsa87-p384-cert":                    "ssh-mldsa87-p384",
		"sk-ssh-ed25519@openssh.com":               "sk-ssh-ed25519",
	} {
		if got := hostKeyBase(base); got != want {
			t.Errorf("hostKeyBase(%q) = %q, want %q", base, got, want)
		}
	}
}

func TestGradeAEADCiphersAndMACs(t *testing.T) {
	in := fakeInit("mlkem1024-sha384")
	in.EncC2S, in.EncS2C = []string{"AEAD_AES_256_GCM"}, []string{"AEAD_AES_256_GCM"}
	in.MacC2S, in.MacS2C = []string{"AEAD_AES_256_GCM"}, []string{"AEAD_AES_256_GCM"}
	r := gradeServer(&probeResult{banner: "SSH-2.0-x", init: in}, 2)
	want(t, r, "kex", gPass) // pure ML-KEM-1024 (draft-harrison-sshm-mlkem)
	want(t, r, "cipher", gPass)
	want(t, r, "mac", gPass)

	// No MACs at all is fine when every cipher is AEAD.
	in.EncC2S, in.EncS2C = []string{"aes256-gcm@openssh.com"}, []string{"aes256-gcm@openssh.com"}
	in.MacC2S, in.MacS2C = nil, nil
	r = gradeServer(&probeResult{banner: "SSH-2.0-x", init: in}, 2)
	want(t, r, "cipher", gPass)
	want(t, r, "mac", gPass)

	// But not when a non-AEAD cipher could need one.
	in.EncC2S = []string{"aes256-gcm@openssh.com", "aes256-ctr"}
	want(t, gradeServer(&probeResult{banner: "SSH-2.0-x", init: in}, 2), "mac", gFail)

	// A non-empty MAC list is still graded even with AEAD-only ciphers (documented choice).
	in.EncC2S = []string{"aes256-gcm@openssh.com"}
	in.MacC2S = []string{"hmac-sha2-256"}
	want(t, gradeServer(&probeResult{banner: "SSH-2.0-x", init: in}, 2), "mac", gFail)
}

func TestGradeSSHv1Banner(t *testing.T) {
	for banner, want_ := range map[string]grade{"SSH-2.0-OpenSSH_10": gPass, "SSH-1.99-OpenSSH_3": gFail, "SSH-1.5-old": gFail} {
		r := gradeServer(&probeResult{banner: banner, init: fakeInit("ecdh-sha2-nistp384")}, 1)
		want(t, r, "ver", want_)
	}
}

func TestGradeCipherAndMAC(t *testing.T) {
	in := fakeInit("ecdh-sha2-nistp384")
	in.EncC2S, in.EncS2C = []string{"chacha20-poly1305@openssh.com"}, []string{"aes128-ctr"}
	in.MacC2S, in.MacS2C = []string{"hmac-sha2-256"}, []string{"hmac-sha1"}
	r := gradeServer(&probeResult{banner: "SSH-2.0-x", init: in}, 1)
	want(t, r, "cipher", gFail) // nothing approved
	want(t, r, "mac", gFail)
	in.EncC2S = []string{"aes256-ctr", "chacha20-poly1305@openssh.com"}
	want(t, gradeServer(&probeResult{banner: "SSH-2.0-x", init: in}, 1), "cipher", gWarn) // approved + extras
}

func TestKexClassification(t *testing.T) {
	for k, pq := range map[string]bool{
		"mlkem768x25519-sha256": true, "sntrup761x25519-sha512@openssh.com": true, "mlkem1024nistp384-sha384": true,
		"mlkem1024-sha384": true, "mlkem512-sha256": true, "sntrup761x25519-sha512": true,
		"curve25519-sha256": false, "ecdh-sha2-nistp384": false, "diffie-hellman-group16-sha512": false,
	} {
		if isPQKex(k) != pq {
			t.Errorf("isPQKex(%s) = %v", k, !pq)
		}
	}
	if !isMLKEM1024("mlkem1024nistp384-sha384") || isMLKEM1024("mlkem768x25519-sha256") {
		t.Error("isMLKEM1024 wrong")
	}
	for _, k := range []string{"diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "curve25519-sha256"} {
		if ap, w := classicalKex(k); ap || w {
			t.Errorf("%s must be non-approved", k)
		}
	}
	if _, w := classicalKex("diffie-hellman-group-exchange-sha256"); !w {
		t.Error("group-exchange-sha256 should warn (modulus unverifiable)")
	}
}

// serveBytes accepts one connection, writes data, and returns the target.
func serveBytes(t *testing.T, data []byte) target {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(io.Discard, io.LimitReader(c, 0))
		c.Write(data)
		time.Sleep(200 * time.Millisecond)
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return target{host: "127.0.0.1", port: port}
}

func kexinitPacket(in *kexInit) []byte {
	p := append([]byte{msgKexInit}, make([]byte, 16)...)
	for _, l := range [][]string{in.Kex, in.HostKey, in.EncC2S, in.EncS2C, in.MacC2S, in.MacS2C, in.CompC2S, in.CompS2C, nil, nil} {
		p = putString(p, []byte(strings.Join(l, ",")))
	}
	p = append(p, 0, 0, 0, 0, 0)
	var buf strings.Builder
	w := writerFunc(func(b []byte) (int, error) { return buf.WriteString(string(b)) })
	writePacket(w, p)
	return []byte(buf.String())
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

func TestProbeParsesKexInitAfterPreBanner(t *testing.T) {
	in := fakeInit("mlkem768x25519-sha256", "curve25519-sha256")
	in.HostKey = []string{"ssh-ed25519"} // no RSA: no second connection needed
	data := append([]byte("Welcome to the test server\r\nSSH-2.0-TestSSH_1.0 comment\r\n"), kexinitPacket(in)...)
	res, err := probe(context.Background(), serveBytes(t, data), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if res.banner != "SSH-2.0-TestSSH_1.0 comment" || software(res.banner) != "TestSSH_1.0" {
		t.Errorf("banner = %q software=%q", res.banner, software(res.banner))
	}
	if strings.Join(res.init.Kex, ",") != "mlkem768x25519-sha256,curve25519-sha256" {
		t.Errorf("kex = %v", res.init.Kex)
	}
}

func TestProbeRejectsNonSSH(t *testing.T) {
	_, err := probe(context.Background(), serveBytes(t, []byte("HTTP/1.1 400 Bad Request\r\n\r\n")), 3*time.Second)
	if err == nil || !strings.Contains(err.Error(), "not an SSH server") {
		t.Fatalf("err = %v, want not an SSH server", err)
	}
}

func TestReadPacketBounds(t *testing.T) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], 1<<30)
	if _, err := readPacket(bufio.NewReader(strings.NewReader(string(l[:])))); err == nil {
		t.Error("oversized packet length must be rejected")
	}
}

func TestApplyIPMode(t *testing.T) {
	in := []target{{host: "example.com", port: "22"}, {host: "1.2.3.4", port: "22"}, {host: "::1", port: "2222"}}
	if got := applyIPMode(in, ipDefault); len(got) != 3 || got[0].network != "" || got[0].dialNetwork() != "tcp" {
		t.Errorf("default mode must not change targets: %+v", got)
	}
	var order []string
	for _, g := range applyIPMode(in, ipDualStack) {
		order = append(order, g.String())
	}
	want_ := "example.com:22 [v4] example.com:22 [v6] 1.2.3.4:22 [v4] [::1]:2222 [v6]"
	if strings.Join(order, " ") != want_ {
		t.Errorf("dual-stack = %v", order)
	}
	if _, err := pickIPMode(true, true, false); err == nil {
		t.Error("-4 with -6 must be an error")
	}
}
