package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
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
	sh, alert, err := exchangeHello(ctx, t, suites, suiteProbeGroups, true, timeout)
	if err != nil || alert {
		return 0, false, err
	}
	for _, s := range suites {
		if s == sh.suite {
			return sh.suite, true, nil
		}
	}
	return sh.suite, false, fmt.Errorf("server chose unoffered suite %#04x", sh.suite)
}

// suiteProbeGroups are offered by suiteProbe, with an X25519 key share. They
// include every PQ group, so a server limited to one still names a suite.
var suiteProbeGroups = append([]uint16{0x001d, 0x0017, 0x0018, 0x0019, 0x11ec, 0x11eb, 0x11ed, 0x0202}, curveIDs(extraPQGroups)...)

// groupProbe offers only the given groups, with no key shares and all TLS 1.3
// cipher suites. A TLS 1.3 server that supports one of them must answer with a
// HelloRetryRequest naming it (RFC 8446 §4.1.4), which identifies the group
// without completing a handshake. This is how tlsscan sees groups Go's
// crypto/tls cannot offer. accepted=false means the server answered with an alert.
func groupProbe(ctx context.Context, t target, groups []uint16, timeout time.Duration) (selected uint16, accepted bool, err error) {
	sh, alert, err := exchangeHello(ctx, t, []uint16{suiteAES128GCM, suiteAES256GCM, suiteChaCha20}, groups, false, timeout)
	switch {
	case err != nil:
		return 0, false, err
	case alert:
		return 0, false, nil
	case sh.group == 0:
		return 0, false, errors.New("ServerHello without key_share")
	}
	for _, g := range groups {
		if g == sh.group {
			return sh.group, true, nil
		}
	}
	return sh.group, false, fmt.Errorf("server selected unoffered group %#04x", sh.group)
}

// exchangeHello sends one hand-built ClientHello over t's transport and reads
// the server's first answer. alert=true means the server refused it.
func exchangeHello(ctx context.Context, t target, suites, groups []uint16, x25519Share bool, timeout time.Duration) (sh serverHello, alert bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if t.proto == "3" {
		return quicHello(ctx, t, suites, groups, x25519Share)
	}
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, t.dialNetwork(), t.addr())
	if err != nil {
		return sh, false, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	hello, err := buildClientHello(t.host, suites, groups, x25519Share)
	if err != nil {
		return sh, false, err
	}
	if _, err := conn.Write(hello); err != nil {
		return sh, false, err
	}
	sh, alert, err = readServerHello(conn)
	sh.addr = remoteIP(conn)
	return sh, alert, err
}

// buildClientHello returns a TLS 1.3-only ClientHello record offering suites
// and groups. With x25519Share it carries one (random) X25519 key share;
// without, an empty key_share list, so the server must send a
// HelloRetryRequest to pick a group.
func buildClientHello(host string, suites, groups []uint16, x25519Share bool) ([]byte, error) {
	hs, err := clientHelloMessage(host, suites, groups, x25519Share, nil)
	if err != nil {
		return nil, err
	}
	return handshakeRecord(hs), nil
}

// handshakeRecord wraps a first-flight handshake message in a TLS record.
func handshakeRecord(msg []byte) []byte {
	rec := []byte{0x16, 0x03, 0x01}
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(msg)))
	return append(rec, msg...)
}

// clientHelloMessage is the ClientHello handshake message of the probes. A
// non-nil quicSCID builds the QUIC form, which offers ALPN h3.
func clientHelloMessage(host string, suites, groups []uint16, x25519Share bool, quicSCID []byte) ([]byte, error) {
	var ks []byte // KeyShareClientHello.client_shares
	if x25519Share {
		share := make([]byte, 32) // any 32 bytes is a valid X25519 public value
		if _, err := rand.Read(share); err != nil {
			return nil, err
		}
		ks = append([]byte{0x00, 0x1d, 0x00, 0x20}, share...)
	}
	var alpn []string
	if quicSCID != nil {
		alpn = []string{"h3"}
	}
	return encodeClientHello(host, suites, groups, ks, alpn, quicSCID)
}

// encodeClientHello builds a TLS 1.3-only ClientHello message carrying the
// encoded key share entries ks. A non-nil quicSCID gives the QUIC form: empty
// session ID and transport parameters with that source connection ID
// (RFC 9001 §8). It never sends signature_algorithms_cert.
func encodeClientHello(host string, suites, groups []uint16, ks []byte, alpn []string, quicSCID []byte) ([]byte, error) {
	u16 := func(b []byte, v uint16) []byte { return binary.BigEndian.AppendUint16(b, v) }
	ext := func(typ uint16, body []byte) []byte {
		b := u16(nil, typ)
		b = u16(b, uint16(len(body)))
		return append(b, body...)
	}

	random := make([]byte, 32)
	sid := make([]byte, 32)
	for _, b := range [][]byte{random, sid} {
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
	g := u16(nil, uint16(2*len(groups)))
	for _, id := range groups {
		g = u16(g, id)
	}
	exts = append(exts, ext(10, g)...)
	sigs := []uint16{0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401, 0x0501, 0x0601, 0x0904, 0x0905, 0x0906}
	sg := u16(nil, uint16(2*len(sigs)))
	for _, id := range sigs {
		sg = u16(sg, id)
	}
	exts = append(exts, ext(13, sg)...)
	exts = append(exts, ext(43, []byte{2, 0x03, 0x04})...) // supported_versions: TLS 1.3 only
	exts = append(exts, ext(51, append(u16(nil, uint16(len(ks))), ks...))...)
	if len(alpn) > 0 {
		var list []byte
		for _, p := range alpn {
			list = append(append(list, byte(len(p))), p...)
		}
		exts = append(exts, ext(16, append(u16(nil, uint16(len(list))), list...))...)
	}
	if quicSCID != nil {
		sid = nil
		// quic_transport_parameters: initial_max_streams_uni (0x09) = 3, which
		// HTTP/3 requires, and initial_source_connection_id (0x0f).
		params := []byte{0x09, 0x01, 0x03, 0x0f, byte(len(quicSCID))}
		exts = append(exts, ext(57, append(params, quicSCID...))...)
	}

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
	return hs, nil
}

// hrrRandom is ServerHello.random in a HelloRetryRequest: SHA-256 of
// "HelloRetryRequest" (RFC 8446 §4.1.3).
var hrrRandom = sha256.Sum256([]byte("HelloRetryRequest"))

// serverHello is what the raw probes read from a ServerHello or HelloRetryRequest.
type serverHello struct {
	suite uint16
	hrr   bool
	group uint16 // key_share group (selected_group in an HRR); 0 if absent
	// keyShare is the server's key_exchange value (ServerHello only).
	keyShare []byte
	addr     string // IP address it came from; set by exchangeHello
}

// readServerHello reads the first record. alert=true means the server
// refused the ClientHello.
func readServerHello(r io.Reader) (sh serverHello, alert bool, err error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return sh, false, err
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	if n == 0 || n > 1<<14+256 {
		return sh, false, errors.New("bad record length")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return sh, false, err
	}
	switch hdr[0] {
	case 0x15: // alert: the server refused everything we offered
		return sh, true, nil
	case 0x16:
	default:
		return sh, false, fmt.Errorf("unexpected record type %#x", hdr[0])
	}
	sh, err = parseServerHello(body)
	return sh, false, err
}

// parseServerHello parses a ServerHello handshake message: type(1) len(3)
// version(2) random(32) sid_len(1) sid cipher(2) compression(1) extensions.
func parseServerHello(b []byte) (serverHello, error) {
	var sh serverHello
	if len(b) < 39 || b[0] != 0x02 {
		return sh, errors.New("not a ServerHello")
	}
	sh.hrr = bytes.Equal(b[6:38], hrrRandom[:])
	i := 4 + 2 + 32
	i += 1 + int(b[i])
	if i+3 > len(b) {
		return sh, errors.New("truncated ServerHello")
	}
	sh.suite = binary.BigEndian.Uint16(b[i : i+2])
	i += 3 // cipher, compression
	if i+2 > len(b) {
		return sh, nil // no extensions (TLS 1.2 and older)
	}
	end := i + 2 + int(binary.BigEndian.Uint16(b[i:i+2]))
	if end > len(b) {
		return sh, errors.New("truncated ServerHello extensions")
	}
	for i += 2; i+4 <= end; {
		typ := binary.BigEndian.Uint16(b[i : i+2])
		l := int(binary.BigEndian.Uint16(b[i+2 : i+4]))
		i += 4
		if i+l > end {
			return sh, errors.New("truncated ServerHello extension")
		}
		if typ == 51 && l >= 2 { // key_share: selected_group (HRR) or KeyShareEntry
			sh.group = binary.BigEndian.Uint16(b[i : i+2])
			if l >= 4 && int(binary.BigEndian.Uint16(b[i+2:i+4])) == l-4 {
				sh.keyShare = b[i+4 : i+l]
			}
		}
		i += l
	}
	return sh, nil
}
