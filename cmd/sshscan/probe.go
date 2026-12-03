package main

// SSH server probing, stdlib only.
//
// Connection 1 reads what the server supports: after the banner exchange an
// SSH server sends SSH_MSG_KEXINIT (RFC 4253 §7.1), a plaintext packet listing
// every key exchange, host key, cipher and MAC algorithm it will accept. We
// never need to send our own KEXINIT for that. A server must accept anything
// it advertises, so "advertised" means "supported".
//
// Connection 2 (only if the server advertises RSA host keys) runs one classical
// ECDH key exchange just far enough to receive the host key blob and measure
// the RSA modulus, since the algorithm name does not carry the key size.

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"time"
)

const clientBanner = "SSH-2.0-sshscan"

const (
	msgDisconnect = 1
	msgIgnore     = 2
	msgDebug      = 4
	msgKexInit    = 20
	msgKexECDHReq = 30
	msgKexECDHRep = 31
)

// kexInit holds the name-lists of a server's SSH_MSG_KEXINIT.
type kexInit struct {
	Kex, HostKey     []string
	EncC2S, EncS2C   []string
	MacC2S, MacS2C   []string
	CompC2S, CompS2C []string
}

// probeResult is everything learned about one server.
type probeResult struct {
	banner  string
	init    *kexInit
	addr    string
	rsaBits int    // modulus size of the RSA host key; 0 = not measured
	rsaNote string // why it was not measured
}

func dial(ctx context.Context, t target, timeout time.Duration) (net.Conn, context.CancelFunc, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, t.dialNetwork(), t.addr())
	if err != nil {
		cancel()
		return nil, nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	return conn, cancel, nil
}

// readBanner returns the server's SSH identification line. Servers may send
// other text lines first (RFC 4253 §4.2).
func readBanner(r *bufio.Reader) (string, error) {
	for i := 0; i < 32; i++ {
		line, err := r.ReadString('\n')
		if len(line) > 4096 {
			return "", errors.New("banner line too long")
		}
		if strings.HasPrefix(line, "SSH-") {
			return strings.TrimRight(line, "\r\n"), nil
		}
		if err != nil {
			if i == 0 && line == "" {
				return "", err
			}
			return "", fmt.Errorf("not an SSH server (got %q)", strings.TrimSpace(truncate(line, 40)))
		}
	}
	return "", errors.New("no SSH banner")
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// readPacket reads one unencrypted SSH binary packet and returns its payload.
func readPacket(r io.Reader) ([]byte, error) {
	var l [4]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(l[:])
	if n < 2 || n > 35000 {
		return nil, fmt.Errorf("implausible packet length %d (encrypted or not SSH)", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	pad := int(buf[0])
	if 1+pad > len(buf) {
		return nil, errors.New("bad padding length")
	}
	return buf[1 : len(buf)-pad], nil
}

// readUntil reads packets until one has message type want, skipping
// IGNORE/DEBUG and failing on DISCONNECT.
func readUntil(r io.Reader, want byte) ([]byte, error) {
	for i := 0; i < 16; i++ {
		p, err := readPacket(r)
		if err != nil {
			return nil, err
		}
		if len(p) == 0 {
			continue
		}
		switch p[0] {
		case want:
			return p, nil
		case msgIgnore, msgDebug:
		case msgDisconnect:
			return nil, disconnectErr(p)
		default:
			return nil, fmt.Errorf("unexpected SSH message %d", p[0])
		}
	}
	return nil, errors.New("no expected message")
}

func disconnectErr(p []byte) error {
	// byte 1, uint32 reason, string description
	if len(p) >= 9 {
		if d, _, ok := getString(p[5:]); ok {
			return fmt.Errorf("server disconnected: %s", truncate(strings.TrimSpace(string(d)), 80))
		}
	}
	return errors.New("server disconnected")
}

func getString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

func parseKexInit(p []byte) (*kexInit, error) {
	if len(p) < 17 || p[0] != msgKexInit {
		return nil, errors.New("not a KEXINIT")
	}
	b := p[17:] // type + 16 byte cookie
	var lists [10][]string
	for i := range lists {
		s, rest, ok := getString(b)
		if !ok {
			return nil, errors.New("truncated KEXINIT")
		}
		b = rest
		if len(s) > 0 {
			lists[i] = strings.Split(string(s), ",")
		}
	}
	return &kexInit{
		Kex: lists[0], HostKey: lists[1],
		EncC2S: lists[2], EncS2C: lists[3],
		MacC2S: lists[4], MacS2C: lists[5],
		CompC2S: lists[6], CompS2C: lists[7],
	}, nil
}

func putString(b []byte, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// writePacket frames payload as an unencrypted SSH packet.
func writePacket(w io.Writer, payload []byte) error {
	pad := 8 - (len(payload)+5)%8
	if pad < 4 {
		pad += 8
	}
	pkt := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+pad))
	pkt = append(pkt, byte(pad))
	pkt = append(pkt, payload...)
	pkt = append(pkt, make([]byte, pad)...)
	_, err := w.Write(pkt)
	return err
}

// exchangeBanners sends ours and reads the server's.
func exchangeBanners(conn net.Conn) (*bufio.Reader, string, error) {
	if _, err := io.WriteString(conn, clientBanner+"\r\n"); err != nil {
		return nil, "", err
	}
	br := bufio.NewReader(conn)
	banner, err := readBanner(br)
	return br, banner, err
}

// probe scans one SSH server.
func probe(ctx context.Context, t target, timeout time.Duration) (*probeResult, error) {
	conn, cancel, err := dial(ctx, t, timeout)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer conn.Close()

	r := &probeResult{}
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		r.addr = a.IP.String()
	}
	br, banner, err := exchangeBanners(conn)
	if err != nil {
		return nil, err
	}
	r.banner = banner
	p, err := readUntil(br, msgKexInit)
	if err != nil {
		return nil, err
	}
	if r.init, err = parseKexInit(p); err != nil {
		return nil, err
	}
	conn.Close()

	if hasRSA(r.init.HostKey) {
		r.rsaBits, r.rsaNote = rsaModulusBits(ctx, t, timeout, r.init)
	}
	return r, nil
}

func hasRSA(algs []string) bool {
	for _, a := range algs {
		if strings.Contains(a, "rsa") {
			return true
		}
	}
	return false
}

func firstCommon(prefer, have []string) string {
	for _, p := range prefer {
		for _, h := range have {
			if p == h {
				return p
			}
		}
	}
	return ""
}

// rsaModulusBits does one classical ECDH exchange to read the RSA host key.
func rsaModulusBits(ctx context.Context, t target, timeout time.Duration, srv *kexInit) (int, string) {
	kex := firstCommon([]string{"curve25519-sha256", "curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521"}, srv.Kex)
	if kex == "" {
		return 0, "no classical ECDH key exchange offered to fetch the RSA key"
	}
	hk := firstCommon([]string{"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"}, srv.HostKey)
	if hk == "" {
		return 0, "no plain RSA host key algorithm (certificates only)"
	}
	var curve ecdh.Curve
	switch kex {
	case "ecdh-sha2-nistp256":
		curve = ecdh.P256()
	case "ecdh-sha2-nistp384":
		curve = ecdh.P384()
	case "ecdh-sha2-nistp521":
		curve = ecdh.P521()
	default:
		curve = ecdh.X25519()
	}
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return 0, err.Error()
	}

	conn, cancel, err := dial(ctx, t, timeout)
	if err != nil {
		return 0, shortErr(err)
	}
	defer cancel()
	defer conn.Close()
	br, _, err := exchangeBanners(conn)
	if err != nil {
		return 0, shortErr(err)
	}

	// Our KEXINIT: one kex, one host key algorithm; for ciphers/MACs offer the
	// server's own lists so negotiation cannot fail on them.
	cookie := make([]byte, 16)
	rand.Read(cookie)
	ki := append([]byte{msgKexInit}, cookie...)
	for _, l := range [][]string{{kex}, {hk}, srv.EncC2S, srv.EncS2C, srv.MacC2S, srv.MacS2C, {"none"}, {"none"}, nil, nil} {
		ki = putString(ki, []byte(strings.Join(l, ",")))
	}
	ki = append(ki, 0, 0, 0, 0, 0) // first_kex_packet_follows, reserved
	if err := writePacket(conn, ki); err != nil {
		return 0, shortErr(err)
	}
	if _, err := readUntil(br, msgKexInit); err != nil {
		return 0, shortErr(err)
	}
	init := putString([]byte{msgKexECDHReq}, priv.PublicKey().Bytes())
	if err := writePacket(conn, init); err != nil {
		return 0, shortErr(err)
	}
	rep, err := readUntil(br, msgKexECDHRep)
	if err != nil {
		return 0, shortErr(err)
	}
	blob, _, ok := getString(rep[1:])
	if !ok {
		return 0, "malformed key exchange reply"
	}
	bits, err := rsaBitsFromBlob(blob)
	if err != nil {
		return 0, err.Error()
	}
	return bits, ""
}

// rsaBitsFromBlob returns the modulus size of an "ssh-rsa" host key blob.
func rsaBitsFromBlob(blob []byte) (int, error) {
	typ, rest, ok := getString(blob)
	if !ok || string(typ) != "ssh-rsa" {
		return 0, fmt.Errorf("host key is %q, not RSA", string(typ))
	}
	_, rest, ok = getString(rest) // e
	if !ok {
		return 0, errors.New("truncated RSA key")
	}
	n, _, ok := getString(rest)
	if !ok {
		return 0, errors.New("truncated RSA key")
	}
	return new(big.Int).SetBytes(n).BitLen(), nil
}

func shortErr(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	msg := strings.Join(strings.Fields(err.Error()), " ")
	msg = strings.TrimPrefix(msg, "dial tcp ")
	return truncate(msg, 100)
}
