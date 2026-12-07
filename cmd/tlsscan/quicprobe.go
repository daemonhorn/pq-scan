package main

// The raw ClientHello probes (rawprobe.go) over QUIC: the ClientHello goes in
// a hand-built Initial packet and the ServerHello, HelloRetryRequest or alert
// is read from the server's Initial. Initial packets are protected with keys
// anyone can derive from the connection ID (RFC 9001 §5.2), so no handshake
// state is needed.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// quicV1Salt is the version 1 initial_salt (RFC 9001 §5.2).
var quicV1Salt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

const (
	quicMinDatagram = 1200 // RFC 9000 §14.1
	gcmTagLen       = 16
)

// initialProtection holds one direction's Initial packet keys.
type initialProtection struct {
	aead cipher.AEAD
	hp   cipher.Block // header protection
	iv   []byte
}

// newInitialProtection derives the "client in" or "server in" keys.
func newInitialProtection(dcid []byte, side string) (p initialProtection, err error) {
	expand := func(secret []byte, label string, n int) []byte {
		info := binary.BigEndian.AppendUint16(nil, uint16(n))
		info = append(info, byte(len("tls13 ")+len(label)))
		info = append(append(info, "tls13 "...), label...)
		info = append(info, 0) // empty context
		out, e := hkdf.Expand(sha256.New, secret, string(info), n)
		err = errors.Join(err, e)
		return out
	}
	initial, e := hkdf.Extract(sha256.New, dcid, quicV1Salt)
	if e != nil {
		return p, e
	}
	secret := expand(initial, side, 32)
	key, iv, hp := expand(secret, "quic key", 16), expand(secret, "quic iv", 12), expand(secret, "quic hp", 16)
	if err != nil {
		return p, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return p, err
	}
	if p.aead, err = cipher.NewGCM(block); err != nil {
		return p, err
	}
	p.hp, err = aes.NewCipher(hp)
	p.iv = iv
	return p, err
}

func (p initialProtection) nonce(pn uint32) []byte {
	n := bytes.Clone(p.iv)
	for i := range 4 {
		n[len(n)-1-i] ^= byte(pn >> (8 * i))
	}
	return n
}

// appendVarint appends a QUIC variable-length integer (RFC 9000 §16).
func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return binary.BigEndian.AppendUint16(b, uint16(v)|0x4000)
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(b, uint32(v)|0x8000_0000)
	}
	return binary.BigEndian.AppendUint64(b, v|0xc000_0000_0000_0000)
}

// quicReader reads QUIC fields; ok turns false on the first short read.
type quicReader struct {
	b  []byte
	ok bool
}

func (r *quicReader) bytes(n uint64) []byte {
	if !r.ok || n > uint64(len(r.b)) {
		r.ok = false
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *quicReader) byte() byte {
	if b := r.bytes(1); b != nil {
		return b[0]
	}
	return 0
}

func (r *quicReader) varint() uint64 {
	if !r.ok || len(r.b) == 0 {
		r.ok = false
		return 0
	}
	b := r.bytes(1 << (r.b[0] >> 6))
	if b == nil {
		return 0
	}
	v := uint64(b[0] & 0x3f)
	for _, c := range b[1:] {
		v = v<<8 | uint64(c)
	}
	return v
}

// sealInitial returns a client Initial datagram carrying hello in a CRYPTO
// frame, padded to the minimum size.
func sealInitial(p initialProtection, dcid, scid, token []byte, pn uint32, hello []byte) []byte {
	hdr := []byte{0xc3, 0, 0, 0, 1} // long header, Initial, 4-byte packet number; version 1
	hdr = append(append(hdr, byte(len(dcid))), dcid...)
	hdr = append(append(hdr, byte(len(scid))), scid...)
	hdr = append(appendVarint(hdr, uint64(len(token))), token...)

	payload := []byte{0x06, 0x00} // CRYPTO, offset 0
	payload = append(appendVarint(payload, uint64(len(hello))), hello...)
	if pad := quicMinDatagram - (len(hdr) + 2 + 4 + len(payload) + gcmTagLen); pad > 0 {
		payload = append(payload, make([]byte, pad)...) // PADDING frames
	}
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(4+len(payload)+gcmTagLen)|0x4000) // Length
	pnOff := len(hdr)
	hdr = binary.BigEndian.AppendUint32(hdr, pn)
	pkt := p.aead.Seal(hdr, p.nonce(pn), payload, hdr)

	var mask [16]byte
	p.hp.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	for i := range 4 {
		pkt[pnOff+i] ^= mask[1+i]
	}
	return pkt
}

// openInitial removes protection from the packet pkt whose packet number
// starts at pnOff, modifying pkt.
func openInitial(p initialProtection, pkt []byte, pnOff int) ([]byte, error) {
	if pnOff+20 > len(pkt) {
		return nil, errors.New("short QUIC packet")
	}
	var mask [16]byte
	p.hp.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	n := int(pkt[0]&0x03) + 1
	var pn uint32
	for i := range n {
		pkt[pnOff+i] ^= mask[1+i]
		pn = pn<<8 | uint32(pkt[pnOff+i])
	}
	return p.aead.Open(nil, p.nonce(pn), pkt[pnOff+n:], pkt[:pnOff+n])
}

// quicExchange is the state of one raw probe.
type quicExchange struct {
	dcid, scid, token []byte
	retried           bool
	crypto            map[uint64][]byte // server CRYPTO data by offset
}

// message returns the server's first handshake message once it is complete.
func (x *quicExchange) message() []byte {
	var msg []byte
	for grew := true; grew; {
		grew = false
		for off, data := range x.crypto {
			if end := off + uint64(len(data)); off <= uint64(len(msg)) && end > uint64(len(msg)) {
				msg = append(msg, data[uint64(len(msg))-off:]...)
				grew = true
			}
		}
	}
	if len(msg) < 4 {
		return nil
	}
	n := 4 + (int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3]))
	if len(msg) < n {
		return nil
	}
	return msg[:n]
}

// quicReply is what a datagram told us.
type quicReply struct {
	done  bool // sh, alert or err is the outcome
	retry bool // resend at once with the new token
	sh    serverHello
	alert bool
	err   error
}

// datagram processes every packet in one received datagram.
func (x *quicExchange) datagram(b []byte, server initialProtection) quicReply {
	for len(b) > 0 && b[0]&0x80 != 0 { // long header packets
		r := quicReader{b: b, ok: true}
		first := r.byte()
		version := r.bytes(4)
		dcid := r.bytes(uint64(r.byte()))
		scid := r.bytes(uint64(r.byte()))
		if !r.ok || !bytes.Equal(dcid, x.scid) {
			break
		}
		switch v := binary.BigEndian.Uint32(version); v {
		case 1:
		case 0:
			return quicReply{done: true, err: errors.New("server does not support QUIC version 1")}
		default:
			return quicReply{}
		}
		typ := first & 0x30
		if typ == 0x30 { // Retry: token, then a 16-byte integrity tag
			if x.retried || len(r.b) <= gcmTagLen {
				break
			}
			x.retried = true
			x.token = bytes.Clone(r.b[:len(r.b)-gcmTagLen])
			x.dcid = bytes.Clone(scid)
			return quicReply{retry: true}
		}
		if typ == 0x00 {
			r.bytes(r.varint()) // token
		}
		length := r.varint()
		pnOff := len(b) - len(r.b)
		if !r.ok || length > uint64(len(r.b)) {
			break
		}
		end := pnOff + int(length)
		if typ == 0x00 {
			if payload, err := openInitial(server, b[:end], pnOff); err == nil {
				if rep := x.frames(payload); rep.done {
					return rep
				}
			}
		}
		b = b[end:]
	}
	return quicReply{}
}

// frames reads an Initial packet's frames (RFC 9000 §12.4).
func (x *quicExchange) frames(payload []byte) quicReply {
	r := quicReader{b: payload, ok: true}
	for r.ok && len(r.b) > 0 {
		switch typ := r.varint(); typ {
		case 0x00, 0x01: // PADDING, PING
		case 0x02, 0x03: // ACK
			r.varint() // largest
			r.varint() // delay
			n := r.varint()
			r.varint() // first range
			for ; n > 0 && r.ok; n-- {
				r.varint()
				r.varint()
			}
			if typ == 0x03 {
				r.varint()
				r.varint()
				r.varint()
			}
		case 0x06: // CRYPTO
			off := r.varint()
			data := r.bytes(r.varint())
			if r.ok {
				x.crypto[off] = bytes.Clone(data)
			}
		case 0x1c: // CONNECTION_CLOSE
			code := r.varint()
			r.varint() // frame type
			reason := r.bytes(r.varint())
			if code >= 0x100 && code <= 0x1ff { // CRYPTO_ERROR: a TLS alert
				return quicReply{done: true, alert: true}
			}
			return quicReply{done: true, err: fmt.Errorf("%w: error %#x %q", errQUICClosed, code, reason)}
		default:
			r.ok = false
		}
	}
	if msg := x.message(); msg != nil {
		sh, err := parseServerHello(msg)
		return quicReply{done: true, sh: sh, err: err}
	}
	return quicReply{}
}

// quicHello sends a hand-built ClientHello to t over QUIC and returns the
// server's answer, retransmitting until ctx expires. alert=true means the
// server refused the ClientHello.
func quicHello(ctx context.Context, t target, suites, groups []uint16, x25519Share bool) (serverHello, bool, error) {
	var none serverHello
	addr, network, err := resolveUDP(ctx, t)
	if err != nil {
		return none, false, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, addr.String())
	if err != nil {
		return none, false, err
	}
	defer conn.Close()

	x := &quicExchange{dcid: make([]byte, 8), scid: make([]byte, 8), crypto: map[uint64][]byte{}}
	for _, b := range [][]byte{x.dcid, x.scid} {
		if _, err := rand.Read(b); err != nil {
			return none, false, err
		}
	}
	hello, err := clientHelloMessage(t.host, suites, groups, x25519Share, x.scid)
	if err != nil {
		return none, false, err
	}

	deadline, _ := ctx.Deadline()
	buf := make([]byte, 65535)
	wait := 500 * time.Millisecond
	for pn := uint32(0); ; pn++ {
		client, err := newInitialProtection(x.dcid, "client in")
		if err != nil {
			return none, false, err
		}
		server, err := newInitialProtection(x.dcid, "server in")
		if err != nil {
			return none, false, err
		}
		// A send or receive error here is an ICMP report from an earlier
		// datagram; keep trying and let the deadline decide.
		conn.Write(sealInitial(client, x.dcid, x.scid, x.token, pn, hello))
		resend := time.Now().Add(wait)
		wait *= 2
		if !deadline.IsZero() && deadline.Before(resend) {
			resend = deadline
		}
		conn.SetReadDeadline(resend)
		for time.Now().Before(resend) {
			n, err := conn.Read(buf)
			if err != nil {
				continue
			}
			rep := x.datagram(buf[:n], server)
			if rep.done {
				rep.sh.addr = addr.Addr().String()
				return rep.sh, rep.alert, rep.err
			}
			if rep.retry {
				break
			}
		}
		if ctx.Err() != nil || (!deadline.IsZero() && !time.Now().Before(deadline)) {
			return none, false, fmt.Errorf("%w: %w", errNoQUIC, context.DeadlineExceeded)
		}
	}
}
