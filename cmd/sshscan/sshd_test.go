package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startSSHD runs an unprivileged OpenSSH sshd on loopback with the given
// directives and host key types ("rsa:2048", "ecdsa:384", "ed25519"), and
// returns its target. The test is skipped if sshd cannot run here.
func startSSHD(t *testing.T, directives string, keys ...string) target {
	t.Helper()
	sshd, err := exec.LookPath("sshd")
	if err != nil {
		sshd = "/usr/sbin/sshd"
		if _, err := os.Stat(sshd); err != nil {
			t.Skip("sshd not installed")
		}
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	var cfg strings.Builder
	for i, k := range keys {
		typ, bits, _ := strings.Cut(k, ":")
		path := filepath.Join(dir, fmt.Sprintf("key%d", i))
		args := []string{"-q", "-t", typ, "-N", "", "-f", path}
		if bits != "" {
			args = append(args, "-b", bits)
		}
		if out, err := exec.Command(keygen, args...).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen %v: %v\n%s", args, err, out)
		}
		fmt.Fprintf(&cfg, "HostKey %s\n", path)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	_, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	fmt.Fprintf(&cfg, "Port %s\nListenAddress 127.0.0.1\nPidFile %s\nStrictModes no\nUsePAM no\nPerSourcePenalties no\nMaxStartups 100:30:200\n%s\n",
		port, filepath.Join(dir, "pid"), directives)
	cfgPath := filepath.Join(dir, "sshd_config")
	os.WriteFile(cfgPath, []byte(cfg.String()), 0o600)
	if out, err := exec.Command(sshd, "-t", "-f", cfgPath).CombinedOutput(); err != nil {
		t.Skipf("sshd rejects config as this user: %v\n%s", err, out)
	}
	var logbuf bytes.Buffer
	cmd := exec.Command(sshd, "-D", "-e", "-f", cfgPath)
	cmd.Stderr = &logbuf
	if err := cmd.Start(); err != nil {
		t.Skip("cannot start sshd:", err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for i := 0; i < 50; i++ {
		if c, err := net.Dial("tcp", "127.0.0.1:"+port); err == nil {
			c.Close()
			return target{host: "127.0.0.1", port: port}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Skipf("sshd did not start: %s", logbuf.String())
	return target{}
}

func sshScan(t *testing.T, tgt target) result {
	t.Helper()
	s := &scanner{timeout: 10 * time.Second, cnsa1: true, cnsa2: true}
	r := s.scan(context.Background(), tgt)
	if r.err != nil {
		t.Fatalf("scan: %v", r.err)
	}
	return r
}

func want(t *testing.T, rep *report, name string, g grade) {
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

func wantAll(t *testing.T, rep *report, ver, kex, kexweak, hostkey, cipher, mac grade) {
	t.Helper()
	for _, c := range []struct {
		n string
		g grade
	}{{"ver", ver}, {"kex", kex}, {"kexweak", kexweak}, {"hostkey", hostkey}, {"cipher", cipher}, {"mac", mac}} {
		want(t, rep, c.n, c.g)
	}
}

// OpenSSH defaults: PQ hybrid preferred, but ML-KEM-768 / classical extras.
func TestSSHDDefaults(t *testing.T) {
	r := sshScan(t, startSSHD(t, "", "rsa:3072", "ed25519"))
	if len(r.pq) == 0 || r.pq[0] != "mlkem768x25519-sha256" || !r.pqPref {
		t.Errorf("pq = %v preferred=%v, want mlkem768x25519-sha256 preferred", r.pq, r.pqPref)
	}
	if r.probe.rsaBits != 3072 {
		t.Errorf("rsaBits = %d, want 3072", r.probe.rsaBits)
	}
	if strings.Contains(strings.Join(cleanKex(r.probe.init.Kex), ","), "ext-info") ||
		strings.Contains(strings.Join(cleanKex(r.probe.init.Kex), ","), "kex-strict") {
		t.Error("pseudo-algorithms must be removed from the kex list")
	}
	if !strings.Contains(r.summary(), "PQ=yes (mlkem768x25519-sha256)") {
		t.Errorf("summary = %q", r.summary())
	}
	// v1: nistp384 present (kex PASS) but curve25519/p256 extras, ed25519 key.
	want(t, r.cnsa1, "kex", gPass)
	want(t, r.cnsa1, "kexweak", gFail)
	want(t, r.cnsa1, "hostkey", gFail)
	// v2: no ML-KEM-1024.
	want(t, r.cnsa2, "kex", gFail)
	want(t, r.cnsa2, "kexweak", gFail)
}

// A server configured to the CNSA 1.0 profile passes CNSA 1.0 everywhere.
func TestSSHDCNSA1Profile(t *testing.T) {
	r := sshScan(t, startSSHD(t, `KexAlgorithms ecdh-sha2-nistp384,diffie-hellman-group16-sha512
HostKeyAlgorithms ecdsa-sha2-nistp384
Ciphers aes256-gcm@openssh.com
MACs hmac-sha2-512`, "ecdsa:384"))
	wantAll(t, r.cnsa1, gPass, gPass, gPass, gPass, gPass, gPass)
	if got := r.cnsa1.short(); got != "PASS" {
		t.Errorf("v1 short = %q", got)
	}
	if len(r.pq) != 0 || !strings.Contains(r.summary(), "PQ=no") {
		t.Errorf("pq = %v", r.pq)
	}
	// CNSA 2.0 needs ML-KEM-1024 and ML-DSA-87; classical cert only warns.
	wantAll(t, r.cnsa2, gPass, gFail, gFail, gWarn, gPass, gPass)
}

func TestSSHDRSAKeySizes(t *testing.T) {
	for _, tc := range []struct {
		bits   string
		v1, v2 grade
	}{{"2048", gWarn, gFail}, {"3072", gPass, gWarn}} {
		r := sshScan(t, startSSHD(t, "HostKeyAlgorithms rsa-sha2-512", "rsa:"+tc.bits))
		want(t, r.cnsa1, "hostkey", tc.v1)
		want(t, r.cnsa2, "hostkey", tc.v2)
	}
}

// rsa-sha2-256 and ssh-rsa signatures are not approved even with a 3072-bit key.
func TestSSHDWeakRSASignatureAlgs(t *testing.T) {
	r := sshScan(t, startSSHD(t, "HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256", "rsa:3072"))
	want(t, r.cnsa1, "hostkey", gFail)
}

func TestSSHDEd25519AndP256Fail(t *testing.T) {
	for _, k := range []string{"ed25519", "ecdsa:256"} {
		r := sshScan(t, startSSHD(t, "", k))
		want(t, r.cnsa1, "hostkey", gFail)
		want(t, r.cnsa2, "hostkey", gFail)
	}
}

func TestSSHDForcedFamilies(t *testing.T) {
	tgt := startSSHD(t, "", "ed25519")
	s := &scanner{timeout: 10 * time.Second}
	tgt.network = "tcp4"
	if r := s.scan(context.Background(), tgt); r.err != nil || ipVersion(r.probe.addr) != 4 {
		t.Fatalf("tcp4: err=%v", r.err)
	}
	tgt.network = "tcp6"
	r := s.scan(context.Background(), tgt)
	if r.err == nil || !strings.Contains(r.summary(), "IPv4 literal; cannot connect over IPv6") {
		t.Fatalf("tcp6 to an IPv4 literal: %q", r.summary())
	}
}

func TestJSONRecord(t *testing.T) {
	r := sshScan(t, startSSHD(t, "", "rsa:3072", "ed25519"))
	j := r.toJSON()
	if j.PQ == nil || !j.PQ.Supported || !j.PQ.Preferred || j.RSABits != 3072 || j.IPVersion != 4 {
		t.Errorf("json wrong: %+v pq=%+v", j, j.PQ)
	}
	if j.CNSA1 == nil || j.CNSA2 == nil || len(j.CNSA1.Checks) != 6 || j.CNSA1.Overall != "FAIL" {
		t.Errorf("cnsa json wrong: %+v", j.CNSA1)
	}
	if j.Algs == nil || len(j.Algs.Kex) == 0 {
		t.Error("algorithms missing")
	}
}
