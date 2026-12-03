package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// TLS 1.3 cipher suite IDs. Go's crypto/tls ignores Config.CipherSuites for
// TLS 1.3, so to learn which suites a server accepts we send our own
// ClientHello and read the cipher suite from the (plaintext) ServerHello.
const (
	suiteAES128GCM uint16 = 0x1301
	suiteAES256GCM uint16 = 0x1302
	suiteChaCha20  uint16 = 0x1303
)

// suiteProbe offers only the given TLS 1.3 cipher suites. It reports the suite
// the server selected, or accepted=false if the server answered with an alert.
// A HelloRetryRequest also names the selected suite, so servers that prefer a
// group we did not send a key share for are still handled.
func suiteProbe(ctx context.Context, t target, suites []uint16, timeout time.Duration) (chosen uint16, accepted bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, t.dialNetwork(), t.addr())
	if err != nil {
		return 0, false, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	hello, err := buildClientHello(t.host, suites)
	if err != nil {
		return 0, false, err
	}
	if _, err := conn.Write(hello); err != nil {
		return 0, false, err
	}
	return readServerHello(conn, suites)
}

func buildClientHello(host string, suites []uint16) ([]byte, error) {
	u16 := func(b []byte, v uint16) []byte { return binary.BigEndian.AppendUint16(b, v) }
	ext := func(typ uint16, body []byte) []byte {
		b := u16(nil, typ)
		b = u16(b, uint16(len(body)))
		return append(b, body...)
	}

	random := make([]byte, 32)
	sid := make([]byte, 32)
	share := make([]byte, 32) // any 32 bytes is a valid X25519 public value
	for _, b := range [][]byte{random, sid, share} {
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
	}

	var exts []byte
	if net.ParseIP(host) == nil {
		name := append([]byte{0}, u16(nil, uint16(len(host)))...)
		name = append(name, host...)
		exts = append(exts, ext(0, append(u16(nil, uint16(len(name))), name...))...)
	}
	groups := []uint16{0x001d, 0x0017, 0x0018, 0x0019, 0x11ec, 0x11eb, 0x11ed, 0x0202}
	g := u16(nil, uint16(2*len(groups)))
	for _, id := range groups {
		g = u16(g, id)
	}
	exts = append(exts, ext(10, g)...)
	sigs := []uint16{0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0904, 0x0905, 0x0906}
	sg := u16(nil, uint16(2*len(sigs)))
	for _, id := range sigs {
		sg = u16(sg, id)
	}
	exts = append(exts, ext(13, sg)...)
	exts = append(exts, ext(43, []byte{2, 0x03, 0x04})...) // supported_versions: TLS 1.3 only
	ks := u16(nil, 0x001d)
	ks = u16(ks, 32)
	ks = append(ks, share...)
	exts = append(exts, ext(51, append(u16(nil, uint16(len(ks))), ks...))...)

	body := u16(nil, 0x0303) // legacy_version
	body = append(body, random...)
	body = append(body, byte(len(sid)))
	body = append(body, sid...)
	body = u16(body, uint16(2*len(suites)))
	for _, s := range suites {
		body = u16(body, s)
	}
	body = append(body, 1, 0) // compression: null
	body = u16(body, uint16(len(exts)))
	body = append(body, exts...)

	hs := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{0x16, 0x03, 0x01}
	rec = u16(rec, uint16(len(hs)))
	return append(rec, hs...), nil
}

func readServerHello(r io.Reader, offered []uint16) (uint16, bool, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, false, err
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	if n == 0 || n > 1<<14+256 {
		return 0, false, errors.New("bad record length")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, false, err
	}
	switch hdr[0] {
	case 0x15: // alert: the server refused every suite we offered
		return 0, false, nil
	case 0x16:
	default:
		return 0, false, fmt.Errorf("unexpected record type %#x", hdr[0])
	}
	// handshake(1) len(3) version(2) random(32) sid_len(1) sid cipher(2)
	if len(body) < 39 || body[0] != 0x02 {
		return 0, false, errors.New("not a ServerHello")
	}
	i := 4 + 2 + 32
	i += 1 + int(body[i])
	if i+2 > len(body) {
		return 0, false, errors.New("truncated ServerHello")
	}
	chosen := binary.BigEndian.Uint16(body[i : i+2])
	for _, s := range offered {
		if s == chosen {
			return chosen, true, nil
		}
	}
	return chosen, false, fmt.Errorf("server chose unoffered suite %#04x", chosen)
}
