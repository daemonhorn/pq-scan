package main

// Fallback for servers that refuse Go's ClientHello but answer ours. The known
// case: Go 1.27 leaves ML-DSA out of signature_algorithms_cert
// (https://go.dev/issue/82536), so a server that enforces that list and has an
// ML-DSA chain answers handshake_failure. The hand-built ClientHello
// (rawprobe.go) does not send the extension. Its reply names the cipher suite
// and group; the certificate stays encrypted without a full handshake.

import (
	"context"
	"crypto/tls"
	"errors"
	"slices"
	"strings"
)

// certNotChecked is shown in place of a certificate verdict.
const certNotChecked = "not checked: Go cannot complete the handshake"

// errGroupRefused is a hand-built group probe the server turned down.
var errGroupRefused = errors.New("group refused")

// handshakeRefused reports whether the server answered a ClientHello with the
// handshake_failure alert (over TCP, or as a QUIC CRYPTO_ERROR).
func handshakeRefused(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "remote error: tls: handshake failure") ||
		strings.Contains(err.Error(), "CRYPTO_ERROR(40)"))
}

// fallback fills r from the server's replies to hand-built ClientHellos,
// offering post-quantum groups first. It reports false, leaving r alone, if
// those get no TLS 1.3 answer either.
func (s *scanner) fallback(ctx context.Context, t target, r *result) bool {
	suites := []uint16{suiteAES128GCM, suiteAES256GCM, suiteChaCha20}
	pq := append(slices.Clone(allPQGroups), extraPQGroups...)
	classical := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	for _, groups := range [][]tls.CurveID{pq, classical} {
		sh, alert, err := exchangeHello(ctx, t, suites, curveIDs(groups), false, s.timeout)
		switch id := tls.CurveID(sh.group); {
		case err != nil:
			return false
		case alert:
			continue
		case !slices.Contains(groups, id): // e.g. not a TLS 1.3 reply
			return false
		default:
			r.version = tls.VersionTLS13
			r.cipher = tls.CipherSuiteName(sh.suite)
			r.addr = sh.addr
			if isPQ(id) {
				r.pq, r.pqGroup, r.pqHRR = true, id, true
			}
			return true
		}
	}
	return false
}

// tryGroups asks whether the server accepts one of groups: with a Go handshake
// normally, or with a hand-built ClientHello when Go's are refused.
func (s *scanner) tryGroups(ctx context.Context, t target, r *result, groups []tls.CurveID) probe {
	if r.goErr == nil {
		return s.handshake(ctx, t, hello{groups: groups})
	}
	p := s.probeGroups(ctx, t, groups)
	switch {
	case p.accepted:
		return probe{state: &tls.ConnectionState{CurveID: p.group}, took: p.took}
	case p.err != nil:
		return probe{err: p.err, took: p.took}
	}
	return probe{err: errGroupRefused, took: p.took}
}
