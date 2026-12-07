package main

import (
	"context"
	"crypto/tls"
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
	p := newPKI(t, time.Now().Add(time.Hour))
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

func TestFallbackWhenGoHandshakeRefused(t *testing.T) {
	for _, h3 := range []bool{false, true} {
		for _, tc := range []struct {
			group tls.CurveID
			pq    string
		}{
			{tls.MLKEM1024, "PQ=yes (MLKEM1024)"},
			{tls.CurveP384, "PQ=no"},
		} {
			var tgt target
			if h3 {
				tgt = serveQUIC(t, refusingGo(t, tc.group), false)
			} else {
				tgt = serve(t, refusingGo(t, tc.group))
			}
			s := &scanner{timeout: 5 * time.Second}
			r := s.scan(context.Background(), tgt)
			line := r.summary()
			if r.err != nil {
				t.Fatalf("h3=%v %s: %q", h3, tc.group, line)
			}
			for _, want := range []string{"TLS1.3", tc.pq, "CERT=WARN (not checked: Go cannot complete the handshake)"} {
				if !strings.Contains(line, want) {
					t.Errorf("h3=%v: summary %q missing %q", h3, line, want)
				}
			}
			if strings.Contains(line, "CERT=ok") || strings.Contains(line, "\n") {
				t.Errorf("h3=%v: bad summary %q", h3, line)
			}
			// Only an --http line claims a version, which cannot be confirmed.
			if got := strings.Contains(line, "ALPN=unconfirmed"); got != h3 {
				t.Errorf("h3=%v: ALPN=unconfirmed present = %v", h3, got)
			}
			v := r.verbose()
			if !strings.Contains(v, "handshake failure") && !strings.Contains(v, "CRYPTO_ERROR(40)") {
				t.Errorf("verbose does not say why Go failed:\n%s", v)
			}
			if strings.Contains(v, "cert verified") || !strings.Contains(v, "address:       127.0.0.1") {
				t.Errorf("verbose:\n%s", v)
			}
			j := r.toJSON()
			if !j.HandshakeIncomplete || j.CertWarning == "" || j.Cert != nil || j.Error != "" ||
				j.TLSVersion != "TLS1.3" || !strings.HasPrefix(j.CipherSuite, "TLS_") || j.PQ == nil || j.PQ.Supported != (tc.group == tls.MLKEM1024) {
				t.Errorf("h3=%v json = %+v pq=%+v", h3, j, j.PQ)
			}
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
	// ver, kex, groups, suite (Go also enables AES-128), cert (not checked)
	wantAll(t, v2, gPass, gPass, gPass, gWarn, gWarn)

	v1, v2 := scan(tls.CurveP384, tls.X25519, tls.X25519MLKEM768)
	wantAll(t, v1, gPass, gPass, gFail, gWarn, gWarn)
	wantAll(t, v2, gPass, gFail, gFail, gWarn, gWarn)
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
