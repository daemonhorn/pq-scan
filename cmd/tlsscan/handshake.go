package main

// A minimal TLS 1.3 client handshake, over TCP, for servers that refuse Go's
// ClientHello (see fallback.go). It goes just far enough to authenticate the
// server: it decrypts the flight up to CertificateVerify, checks that
// signature, and closes. Nothing is sent after the ClientHello, so there is no
// application data to protect. Chain trust is judged by the caller.

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"slices"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// Handshake message types (RFC 8446 §4).
const (
	msgServerHello         = 2
	msgEncryptedExtensions = 8
	msgCertificate         = 11
	msgCertificateRequest  = 13
	msgCertificateVerify   = 15
)

// maxFlight bounds what one server may make us buffer.
const maxFlight = 256 << 10

// serverFlight is what the server's side of the handshake showed.
type serverFlight struct {
	suite uint16
	alpn  string
	chain []*x509.Certificate // as presented, leaf first
	addr  string
	// proofErr is set when CertificateVerify does not match the leaf: the
	// server did not show it holds the certificate's key.
	proofErr error
}

// newKeyShare returns a ClientHello key share for group and the function that
// turns the server's share into the shared secret. Hybrids are laid out as in
// draft-ietf-tls-ecdhe-mlkem: X25519MLKEM768 puts ML-KEM first, the NIST-curve
// hybrids put ECDH first.
func newKeyShare(group tls.CurveID) ([]byte, func([]byte) ([]byte, error), error) {
	var (
		curve      ecdh.Curve
		kem        crypto.Decapsulator
		kemFirst   bool
		ctSize     int
		kemVariant int
		err        error
	)
	switch group {
	case tls.X25519:
		curve = ecdh.X25519()
	case tls.CurveP256:
		curve = ecdh.P256()
	case tls.CurveP384:
		curve = ecdh.P384()
	case tls.CurveP521:
		curve = ecdh.P521()
	case tls.X25519MLKEM768:
		curve, kemVariant, kemFirst = ecdh.X25519(), 768, true
	case tls.SecP256r1MLKEM768:
		curve, kemVariant = ecdh.P256(), 768
	case tls.SecP384r1MLKEM1024:
		curve, kemVariant = ecdh.P384(), 1024
	case groupMLKEM768:
		kemVariant = 768
	case tls.MLKEM1024:
		kemVariant = 1024
	default:
		return nil, nil, fmt.Errorf("tlsscan cannot compute a %s key share", groupName(group))
	}
	switch kemVariant {
	case 768:
		kem, err = mlkem.GenerateKey768()
		ctSize = mlkem.CiphertextSize768
	case 1024:
		kem, err = mlkem.GenerateKey1024()
		ctSize = mlkem.CiphertextSize1024
	}
	if err != nil {
		return nil, nil, err
	}
	var priv *ecdh.PrivateKey
	var ecShare, kemShare []byte
	if curve != nil {
		if priv, err = curve.GenerateKey(rand.Reader); err != nil {
			return nil, nil, err
		}
		ecShare = priv.PublicKey().Bytes()
	}
	if kemVariant != 0 {
		kemShare = kem.Encapsulator().Bytes()
	}
	share := slices.Concat(ecShare, kemShare)
	if kemFirst {
		share = slices.Concat(kemShare, ecShare)
	}

	finish := func(server []byte) ([]byte, error) {
		if len(server) != len(ecShare)+ctSize {
			return nil, fmt.Errorf("server key share is %d bytes", len(server))
		}
		ecPart, ct := server[:len(ecShare)], server[len(ecShare):]
		if kemFirst {
			ct, ecPart = server[:ctSize], server[ctSize:]
		}
		var ecSecret, kemSecret []byte
		if priv != nil {
			pub, err := curve.NewPublicKey(ecPart)
			if err != nil {
				return nil, err
			}
			if ecSecret, err = priv.ECDH(pub); err != nil {
				return nil, err
			}
		}
		if kemVariant != 0 {
			var err error
			if kemSecret, err = kem.Decapsulate(ct); err != nil {
				return nil, err
			}
		}
		if kemFirst {
			return slices.Concat(kemSecret, ecSecret), nil
		}
		return slices.Concat(ecSecret, kemSecret), nil
	}
	return share, finish, nil
}

// expandLabel is HKDF-Expand-Label (RFC 8446 §7.1).
func expandLabel(h func() hash.Hash, secret []byte, label string, context []byte, n int) ([]byte, error) {
	info := binary.BigEndian.AppendUint16(nil, uint16(n))
	info = append(info, byte(len("tls13 ")+len(label)))
	info = append(append(info, "tls13 "...), label...)
	info = append(append(info, byte(len(context))), context...)
	return hkdf.Expand(h, secret, string(info), n)
}

// serverHandshakeKeys derives the server's handshake record protection from
// the key exchange secret and the ClientHello and ServerHello messages.
func serverHandshakeKeys(suite uint16, shared, transcript []byte) (aead cipher.AEAD, iv []byte, h func() hash.Hash, err error) {
	h, keyLen := sha256.New, 16
	switch suite {
	case suiteAES128GCM:
	case suiteAES256GCM:
		h, keyLen = sha512.New384, 32
	case suiteChaCha20:
		keyLen = 32
	default:
		return nil, nil, nil, fmt.Errorf("server chose unoffered suite %#04x", suite)
	}
	sum := func(b []byte) []byte {
		d := h()
		d.Write(b)
		return d.Sum(nil)
	}
	zeros := make([]byte, h().Size())
	early, err := hkdf.Extract(h, zeros, nil)
	if err != nil {
		return
	}
	derived, err := expandLabel(h, early, "derived", sum(nil), len(zeros))
	if err != nil {
		return
	}
	handshake, err := hkdf.Extract(h, shared, derived)
	if err != nil {
		return
	}
	traffic, err := expandLabel(h, handshake, "s hs traffic", sum(transcript), len(zeros))
	if err != nil {
		return
	}
	key, err := expandLabel(h, traffic, "key", nil, keyLen)
	if err != nil {
		return
	}
	if iv, err = expandLabel(h, traffic, "iv", nil, 12); err != nil {
		return
	}
	if suite == suiteChaCha20 {
		aead, err = chacha20poly1305.New(key)
		return
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return
	}
	aead, err = cipher.NewGCM(block)
	return
}

// flightReader reassembles handshake messages from records, which are
// plaintext until protect is called.
type flightReader struct {
	r     io.Reader
	aead  cipher.AEAD
	iv    []byte
	seq   uint64
	buf   []byte
	total int
}

func (f *flightReader) protect(aead cipher.AEAD, iv []byte) { f.aead, f.iv = aead, iv }

// record adds the next record's handshake bytes to buf.
func (f *flightReader) record() error {
	var hdr [5]byte
	if _, err := io.ReadFull(f.r, hdr[:]); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint16(hdr[3:]))
	if n == 0 || n > 1<<14+256 {
		return errors.New("bad record length")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(f.r, body); err != nil {
		return err
	}
	if f.total += n; f.total > maxFlight {
		return errors.New("server flight too large")
	}
	typ := hdr[0]
	if typ == 0x14 { // change_cipher_spec, for middlebox compatibility
		return nil
	}
	if f.aead != nil {
		if typ != 0x17 {
			return fmt.Errorf("unencrypted record type %#x", typ)
		}
		nonce := slices.Clone(f.iv)
		for i := range 8 {
			nonce[len(nonce)-1-i] ^= byte(f.seq >> (8 * i))
		}
		f.seq++
		plain, err := f.aead.Open(nil, nonce, body, hdr[:])
		if err != nil {
			return fmt.Errorf("decrypting the server's flight: %w", err)
		}
		end := len(plain)
		for end > 0 && plain[end-1] == 0 { // padding
			end--
		}
		if end == 0 {
			return errors.New("empty record")
		}
		typ, body = plain[end-1], plain[:end-1]
	}
	switch typ {
	case 0x16:
		f.buf = append(f.buf, body...)
		return nil
	case 0x15:
		if len(body) >= 2 { // worded as Go words it
			return fmt.Errorf("remote error: %w", tls.AlertError(body[1]))
		}
		return errors.New("server sent a TLS alert")
	}
	return fmt.Errorf("unexpected record type %#x", typ)
}

// next returns the next whole handshake message, header included.
func (f *flightReader) next() ([]byte, error) {
	for {
		if len(f.buf) >= 4 {
			n := 4 + (int(f.buf[1])<<16 | int(f.buf[2])<<8 | int(f.buf[3]))
			if n > maxFlight {
				return nil, errors.New("handshake message too large")
			}
			if len(f.buf) >= n {
				msg := f.buf[:n:n]
				f.buf = f.buf[n:]
				return msg, nil
			}
		}
		if err := f.record(); err != nil {
			return nil, err
		}
	}
}

// readServerFlight handshakes with t offering only group and suites.
func readServerFlight(ctx context.Context, t target, group tls.CurveID, suites []uint16, timeout time.Duration) (out serverFlight, err error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	share, finish, err := newKeyShare(group)
	if err != nil {
		return out, err
	}
	alpn := []string{"h2", "http/1.1"}
	if t.proto != "" {
		alpn = []string{alpnID(t.proto)}
	}
	entry := binary.BigEndian.AppendUint16(nil, uint16(group))
	entry = binary.BigEndian.AppendUint16(entry, uint16(len(share)))
	hello, err := encodeClientHello(t.host, suites, []uint16{uint16(group)}, append(entry, share...), alpn, nil)
	if err != nil {
		return out, err
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, t.dialNetwork(), t.addr())
	if err != nil {
		return out, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	out.addr = remoteIP(conn)
	if _, err := conn.Write(handshakeRecord(hello)); err != nil {
		return out, err
	}

	f := &flightReader{r: conn}
	shMsg, err := f.next()
	if err != nil {
		return out, err
	}
	if shMsg[0] != msgServerHello {
		return out, errors.New("not a ServerHello")
	}
	sh, err := parseServerHello(shMsg)
	switch {
	case err != nil:
		return out, err
	case sh.hrr:
		return out, errors.New("server asked for a second ClientHello (HelloRetryRequest)")
	case sh.group != uint16(group) || sh.keyShare == nil:
		return out, errors.New("ServerHello has no key share for the offered group")
	case !slices.Contains(suites, sh.suite):
		return out, fmt.Errorf("server chose unoffered suite %#04x", sh.suite)
	case len(f.buf) != 0:
		return out, errors.New("data after ServerHello in a plaintext record")
	}
	out.suite = sh.suite
	shared, err := finish(sh.keyShare)
	if err != nil {
		return out, err
	}
	transcript := slices.Concat(hello, shMsg)
	aead, iv, h, err := serverHandshakeKeys(sh.suite, shared, transcript)
	if err != nil {
		return out, err
	}
	f.protect(aead, iv)

	for {
		msg, err := f.next()
		if err != nil {
			return out, err
		}
		switch body := msg[4:]; msg[0] {
		case msgEncryptedExtensions:
			out.alpn = parseALPN(body)
		case msgCertificateRequest:
		case msgCertificate:
			if out.chain, err = parseCertificateMessage(body); err != nil {
				return out, err
			}
		case msgCertificateVerify:
			if len(out.chain) == 0 {
				return out, errors.New("no certificate presented")
			}
			d := h()
			d.Write(transcript)
			out.proofErr, err = checkCertificateVerify(out.chain[0], body, d.Sum(nil))
			return out, err
		default:
			return out, fmt.Errorf("unexpected handshake message type %d", msg[0])
		}
		transcript = append(transcript, msg...)
	}
}

// parseALPN returns the protocol named in an EncryptedExtensions body, or "".
func parseALPN(b []byte) string {
	r := quicReader{b: b, ok: true}
	u16 := func(r *quicReader) uint16 {
		if v := r.bytes(2); v != nil {
			return binary.BigEndian.Uint16(v)
		}
		return 0
	}
	r = quicReader{b: r.bytes(uint64(u16(&r))), ok: r.ok}
	for r.ok && len(r.b) > 0 {
		typ := u16(&r)
		ext := quicReader{b: r.bytes(uint64(u16(&r))), ok: r.ok}
		if typ == 16 {
			u16(&ext) // list length
			return string(ext.bytes(uint64(ext.byte())))
		}
	}
	return ""
}

// parseCertificateMessage parses a TLS 1.3 Certificate body (RFC 8446 §4.4.2).
func parseCertificateMessage(b []byte) ([]*x509.Certificate, error) {
	r := quicReader{b: b, ok: true}
	u24 := func(r *quicReader) uint64 {
		if v := r.bytes(3); v != nil {
			return uint64(v[0])<<16 | uint64(v[1])<<8 | uint64(v[2])
		}
		return 0
	}
	r.bytes(uint64(r.byte())) // certificate_request_context
	list := quicReader{b: r.bytes(u24(&r)), ok: r.ok}
	var out []*x509.Certificate
	for list.ok && len(list.b) > 0 {
		der := list.bytes(u24(&list))
		if ext := list.bytes(2); ext != nil {
			list.bytes(uint64(binary.BigEndian.Uint16(ext)))
		}
		if !list.ok {
			break
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		out = append(out, cert)
	}
	if !list.ok {
		return nil, errors.New("truncated Certificate message")
	}
	return out, nil
}

// signatureSchemes maps TLS 1.3 CertificateVerify schemes to x509's names.
var signatureSchemes = map[uint16]x509.SignatureAlgorithm{
	0x0403: x509.ECDSAWithSHA256, 0x0503: x509.ECDSAWithSHA384, 0x0603: x509.ECDSAWithSHA512,
	0x0804: x509.SHA256WithRSAPSS, 0x0805: x509.SHA384WithRSAPSS, 0x0806: x509.SHA512WithRSAPSS,
	0x0807: x509.PureEd25519,
	0x0904: x509.MLDSA44, 0x0905: x509.MLDSA65, 0x0906: x509.MLDSA87,
}

// checkCertificateVerify checks the server's signature over the transcript
// (RFC 8446 §4.4.3). err means it could not be checked; proofErr that it was
// checked and is wrong.
func checkCertificateVerify(leaf *x509.Certificate, body, transcriptHash []byte) (proofErr, err error) {
	if len(body) < 4 || int(binary.BigEndian.Uint16(body[2:])) != len(body)-4 {
		return nil, errors.New("truncated CertificateVerify")
	}
	scheme := binary.BigEndian.Uint16(body)
	alg, ok := signatureSchemes[scheme]
	if !ok {
		return nil, fmt.Errorf("cannot check signature scheme %#04x", scheme)
	}
	signed := slices.Concat(slices.Repeat([]byte{0x20}, 64), []byte("TLS 1.3, server CertificateVerify\x00"), transcriptHash)
	if e := leaf.CheckSignature(alg, signed, body[4:]); e != nil {
		return fmt.Errorf("server did not prove it holds the certificate key: %w", e), nil
	}
	return nil, nil
}
