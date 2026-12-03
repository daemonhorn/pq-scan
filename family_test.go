package main

import (
	"context"
	"crypto/tls"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestPickIPMode(t *testing.T) {
	for _, tc := range []struct {
		v4, v6, dual bool
		want         ipMode
		wantErr      bool
	}{
		{false, false, false, ipDefault, false},
		{true, false, false, ipV4Only, false},
		{false, true, false, ipV6Only, false},
		{false, false, true, ipDualStack, false},
		{true, true, false, ipDefault, true},
		{true, false, true, ipDefault, true},
		{false, true, true, ipDefault, true},
	} {
		got, err := pickIPMode(tc.v4, tc.v6, tc.dual)
		if (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("pickIPMode(%v,%v,%v) = %v, %v", tc.v4, tc.v6, tc.dual, got, err)
		}
	}
}

func TestApplyIPMode(t *testing.T) {
	in := []target{{host: "example.com", port: "443"}, {host: "1.2.3.4", port: "443"}, {host: "::1", port: "8443"}}

	// Default mode must leave targets untouched: the OS/Go dialer chooses.
	if got := applyIPMode(in, ipDefault); !reflect.DeepEqual(got, in) {
		t.Errorf("default mode changed targets: %+v", got)
	}
	for _, g := range applyIPMode(in, ipDefault) {
		if g.network != "" || g.tag != "" || g.dialNetwork() != "tcp" {
			t.Errorf("default target should dial plain tcp: %+v", g)
		}
	}
	for mode, net := range map[ipMode]string{ipV4Only: "tcp4", ipV6Only: "tcp6"} {
		got := applyIPMode(in, mode)
		if len(got) != len(in) {
			t.Fatalf("mode %v: %d targets, want %d", mode, len(got), len(in))
		}
		for _, g := range got {
			if g.network != net || g.tag != "" {
				t.Errorf("mode %v: %+v", mode, g)
			}
		}
	}
	got := applyIPMode(in, ipDualStack)
	var order []string
	for _, g := range got {
		order = append(order, g.String())
	}
	want := []string{"example.com:443 [v4]", "example.com:443 [v6]", "1.2.3.4:443 [v4]", "[::1]:8443 [v6]"}
	if !reflect.DeepEqual(order, want) {
		t.Errorf("dual-stack targets = %v, want %v", order, want)
	}
}

func TestFamilyErr(t *testing.T) {
	const m = "dial tcp6: lookup x: no suitable address found"
	for _, tc := range []struct {
		t    target
		want string
	}{
		{target{host: "x.example", network: "tcp6"}, "no IPv6 address (no AAAA record)"},
		{target{host: "x.example", network: "tcp4"}, "no IPv4 address (no A record)"},
		{target{host: "1.1.1.1", network: "tcp6"}, "IPv4 literal; cannot connect over IPv6"},
		{target{host: "::1", network: "tcp4"}, "IPv6 literal; cannot connect over IPv4"},
		{target{host: "x.example"}, m}, // default mode: message untouched
	} {
		if got := familyErr(tc.t, m); got != tc.want {
			t.Errorf("familyErr(%+v) = %q, want %q", tc.t, got, tc.want)
		}
	}
	if got := familyErr(target{network: "tcp4"}, "connection refused"); got != "connection refused" {
		t.Errorf("unrelated errors must pass through, got %q", got)
	}
}

func TestForcedIPv4(t *testing.T) {
	p := newPKI(t, time.Now().Add(time.Hour))
	tgt := serve(t, &tls.Config{Certificates: []tls.Certificate{p.leaf}})
	tgt.host, tgt.network = "127.0.0.1", "tcp4"
	s := &scanner{timeout: 3 * time.Second, roots: p.pool}
	r := s.scan(context.Background(), tgt)
	if r.err != nil || ipVersion(r.addr) != 4 {
		t.Fatalf("err=%v addr=%q, want a successful IPv4 scan", r.err, r.addr)
	}
	if j := r.toJSON(); j.IPVersion != 4 || j.Address != "127.0.0.1" {
		t.Errorf("json address/version = %q/%d", j.Address, j.IPVersion)
	}

	// Forcing IPv6 at an IPv4 literal fails with a clear reason.
	tgt.network = "tcp6"
	r = s.scan(context.Background(), tgt)
	if r.err == nil || !strings.Contains(r.summary(), "IPv4 literal; cannot connect over IPv6") {
		t.Fatalf("want clear family error, got %q", r.summary())
	}
	if j := r.toJSON(); j.IPVersion != 6 || !strings.Contains(j.Error, "IPv4 literal") {
		t.Errorf("json for failed forced scan: %+v", j)
	}
}

func TestForcedIPv6(t *testing.T) {
	p := newPKI(t, time.Now().Add(time.Hour))
	l, err := tls.Listen("tcp6", "[::1]:0", &tls.Config{Certificates: []tls.Certificate{p.leaf}})
	if err != nil {
		t.Skip("no IPv6 loopback:", err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	s := &scanner{timeout: 3 * time.Second, roots: p.pool, cnsa2: true, ech: false}
	r := s.scan(context.Background(), target{host: "::1", port: port, network: "tcp6"})
	if r.err != nil || ipVersion(r.addr) != 6 {
		t.Fatalf("err=%v addr=%q, want a successful IPv6 scan", r.err, r.addr)
	}
	// every CNSA probe (including the raw ClientHello) must use the same family
	if r.cnsa2 == nil {
		t.Fatal("cnsa2 report missing: probes failed over IPv6")
	}
	for _, k := range r.cnsa2.checks {
		if strings.Contains(k.note, "inconclusive") {
			t.Errorf("probe %s did not reach the IPv6 server: %s", k.name, k.note)
		}
	}
}
