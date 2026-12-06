package main

import (
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// helloRetry builds a HelloRetryRequest record selecting group.
func helloRetry(group uint16) []byte {
	ext := []byte{0, 43, 0, 2, 0x03, 0x04}                      // supported_versions: TLS 1.3
	ext = append(ext, 0, 51, 0, 2, byte(group>>8), byte(group)) // key_share: selected_group
	body := []byte{0x03, 0x03}
	body = append(body, hrrRandom[:]...)
	body = append(body, 0)          // empty session id
	body = append(body, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	body = append(body, 0)          // compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{0x02, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x03, 0, byte(len(hs))}, hs...)
}

// clientHelloGroups returns the supported_groups and the number of key
// shares in a raw ClientHello record.
func clientHelloGroups(t *testing.T, rec []byte) (groups []uint16, shares int) {
	t.Helper()
	b := rec[5+4:] // record header, handshake header
	i := 2 + 32
	i += 1 + int(b[i])                                 // session id
	i += 2 + int(binary.BigEndian.Uint16(b[i:]))       // cipher suites
	i += 1 + int(b[i])                                 // compression
	end := i + 2 + int(binary.BigEndian.Uint16(b[i:])) // extensions
	for i += 2; i < end; {
		typ, l := binary.BigEndian.Uint16(b[i:]), int(binary.BigEndian.Uint16(b[i+2:]))
		v := b[i+4 : i+4+l]
		switch typ {
		case 10:
			for j := 2; j+1 < len(v); j += 2 {
				groups = append(groups, binary.BigEndian.Uint16(v[j:]))
			}
		case 51:
			for j := 2; j+4 <= len(v); j += 4 + int(binary.BigEndian.Uint16(v[j+2:])) {
				shares++
			}
		}
		i += 4 + l
	}
	return groups, shares
}

// hrrServer answers every ClientHello with a HelloRetryRequest for group if
// it was offered, else a handshake_failure alert. It records what it saw.
func hrrServer(t *testing.T, group uint16, seen chan<- []byte) target {
	t.Helper()
	return fakeHelloServer(t, seen, func(rec []byte) []byte {
		groups, _ := clientHelloGroups(t, rec)
		for _, g := range groups {
			if g == group {
				return helloRetry(group)
			}
		}
		return []byte{0x15, 0x03, 0x03, 0, 2, 2, 40} // fatal handshake_failure
	})
}

// fakeHelloServer replies to each ClientHello with reply(offered groups); a
// nil reply leaves the connection open and silent, so the client times out.
func fakeHelloServer(t *testing.T, seen chan<- []byte, reply func([]byte) []byte) target {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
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
			var hdr [5]byte
			io.ReadFull(c, hdr[:])
			rec := make([]byte, 5+int(binary.BigEndian.Uint16(hdr[3:])))
			copy(rec, hdr[:])
			io.ReadFull(c, rec[5:])
			select {
			case seen <- rec:
			default:
			}
			if b := reply(rec); b != nil {
				c.Write(b)
				c.Close()
			}
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return target{host: "127.0.0.1", port: port}
}

func TestParseServerHelloHRR(t *testing.T) {
	sh, err := parseServerHello(helloRetry(0x0201)[5:])
	if err != nil || !sh.hrr || sh.group != 0x0201 || sh.suite != 0x1301 {
		t.Fatalf("parseServerHello = %+v, %v", sh, err)
	}
	for _, n := range []int{10, 39, 45, 50} { // truncations must not panic
		parseServerHello(helloRetry(0x0201)[5 : 5+n])
	}
}

func TestGroupProbe(t *testing.T) {
	seen := make(chan []byte, 4)
	tgt := hrrServer(t, uint16(groupMLKEM768), seen)
	ctx := context.Background()

	g, ok, err := groupProbe(ctx, tgt, curveIDs(extraPQGroups), 3*time.Second)
	if err != nil || !ok || g != uint16(groupMLKEM768) {
		t.Fatalf("groupProbe = %#04x, %v, %v", g, ok, err)
	}
	groups, shares := clientHelloGroups(t, <-seen)
	if len(groups) != len(extraPQGroups) || shares != 0 {
		t.Errorf("ClientHello offered %#04x with %d key shares; want the %d extra groups and no shares", groups, shares, len(extraPQGroups))
	}
	for _, g := range groups {
		if g == 0x6399 || g == 0x639a {
			t.Errorf("Kyber draft group %#04x offered", g)
		}
	}

	// A server without the group answers with an alert: rejected, no error.
	if g, ok, err := groupProbe(ctx, tgt, []uint16{uint16(groupMLKEM512)}, 3*time.Second); ok || err != nil {
		t.Errorf("unsupported group: %#04x, %v, %v", g, ok, err)
	}
	<-seen
}

// openSSLServer starts openssl s_server with a P-384 certificate and the given
// -groups list, or skips the test if openssl cannot.
func openSSLServer(t *testing.T, groups string) (target, *x509.CertPool) {
	t.Helper()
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
		"-key", filepath.Join(dir, "k.pem"), "-tls1_3", "-groups", groups, "-quiet")
	if err := cmd.Start(); err != nil {
		t.Skip("cannot start openssl s_server:", err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for i := 0; i < 50; i++ {
		if c, err := net.Dial("tcp", "127.0.0.1:"+port); err == nil {
			c.Close()
			return target{host: "localhost", port: port}, p.pool
		}
		if cmd.ProcessState != nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Skipf("openssl s_server -groups %s did not start (OpenSSL 3.5+ needed for ML-KEM)", groups)
	return target{}, nil
}

// TestScanPureMLKEMViaOpenSSL: a server whose only PQ group is one Go cannot
// offer is reported PQ=yes through the HelloRetryRequest probe.
func TestScanPureMLKEMViaOpenSSL(t *testing.T) {
	for _, tc := range []struct {
		groups string
		want   tls.CurveID
	}{
		{"MLKEM768:X25519", groupMLKEM768},
		{"MLKEM512:X25519", groupMLKEM512},
	} {
		tgt, pool := openSSLServer(t, tc.groups)
		s := &scanner{timeout: 5 * time.Second, roots: pool}
		r := s.scan(context.Background(), tgt)
		if r.err != nil {
			t.Fatalf("%s: scan: %v", tc.groups, r.err)
		}
		if !r.pq || r.pqGroup != tc.want || !r.pqHRR {
			t.Errorf("%s: pq=%v group=%s hrr=%v, want %s via HRR", tc.groups, r.pq, groupName(r.pqGroup), r.pqHRR, groupName(tc.want))
		}
		if j := r.toJSON(); j.PQ == nil || j.PQ.Group != groupName(tc.want) || !j.PQ.HelloRetryOnly {
			t.Errorf("%s: json pq = %+v", tc.groups, j.PQ)
		}
	}
}

// TestCNSA2GroupsSeesExtraGroups: ML-KEM-1024 plus pure MLKEM768. Go's weak-group
// probe cannot offer MLKEM768, so only the HRR probe catches it.
func TestCNSA2GroupsSeesExtraGroups(t *testing.T) {
	tgt, pool := openSSLServer(t, "MLKEM1024:MLKEM768")
	s := &scanner{timeout: 5 * time.Second, roots: pool, cnsa2: true}
	r := s.scan(context.Background(), tgt)
	if r.err != nil {
		t.Fatalf("scan: %v", r.err)
	}
	if !r.pq || r.pqGroup != tls.MLKEM1024 || r.pqHRR {
		t.Errorf("pq=%v group=%s hrr=%v, want MLKEM1024 by handshake", r.pq, groupName(r.pqGroup), r.pqHRR)
	}
	want(t, r.cnsa2, "kex", gPass)
	want(t, r.cnsa2, "groups", gFail)
	for _, k := range r.cnsa2.checks {
		if k.name == "groups" && k.note != "accepts non-approved group MLKEM768; remove it" {
			t.Errorf("groups note = %q", k.note)
		}
	}
}

// TestCNSA2X448Hybrid: a server whose only ML-KEM-1024 group is MLKEM1024X448
// warns in kex (X448 is not a CNSA algorithm), and so does accepting it in groups.
func TestCNSA2X448Hybrid(t *testing.T) {
	tgt := hrrServer(t, uint16(groupMLKEM1024X448), make(chan []byte, 16))
	s := &scanner{timeout: 3 * time.Second}
	r := &result{t: tgt, version: tls.VersionTLS13, pq: true, pqGroup: groupMLKEM1024X448, pqHRR: true}
	rep := &cnsaReport{profile: cnsa2}
	s.cnsaKex(context.Background(), tgt, r, rep)
	s.cnsaGroups(context.Background(), tgt, r, rep)
	want(t, rep, "kex", gWarn)
	want(t, rep, "groups", gWarn)
	for _, k := range rep.checks {
		if !strings.Contains(k.note, "MLKEM1024X448") {
			t.Errorf("%s note = %q", k.name, k.note)
		}
	}
}

// TestCNSA2X448ProbeTimeout: if only the X448 probe stalls, the result is
// inconclusive (WARN), never a PASS or a contradictory FAIL.
func TestCNSA2X448ProbeTimeout(t *testing.T) {
	alert := []byte{0x15, 0x03, 0x03, 0, 2, 2, 40}
	tgt := fakeHelloServer(t, make(chan []byte, 16), func(rec []byte) []byte {
		if groups, _ := clientHelloGroups(t, rec); len(groups) == 1 && groups[0] == uint16(groupMLKEM1024X448) {
			return nil // stall
		}
		return alert
	})
	s := &scanner{timeout: 500 * time.Millisecond}
	r := &result{t: tgt, version: tls.VersionTLS13, pq: true, pqGroup: groupMLKEM1024X448, pqHRR: true}
	rep := &cnsaReport{profile: cnsa2}
	s.cnsaKex(context.Background(), tgt, r, rep)
	s.cnsaGroups(context.Background(), tgt, r, rep)
	want(t, rep, "kex", gWarn)
	want(t, rep, "groups", gWarn)
}
