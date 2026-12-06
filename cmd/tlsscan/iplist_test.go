package main

import (
	"strings"
	"testing"
)

func hostsOf(ts []target) string {
	var hs []string
	for _, t := range ts {
		hs = append(hs, t.host)
	}
	return strings.Join(hs, ",")
}

func TestParseIPList(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"192.0.2.1", "192.0.2.1"},
		{"2001:db8::1", "2001:db8::1"},
		{"[2001:db8::1]", "2001:db8::1"},
		{"::ffff:192.0.2.1", "192.0.2.1"},
		{" 192.0.2.1 , 2001:db8::1 ,", "192.0.2.1,2001:db8::1"},
		{"192.0.2.0/30", "192.0.2.1,192.0.2.2"},                              // network and broadcast skipped
		{"192.0.2.9/30", "192.0.2.9,192.0.2.10"},                             // host bits masked off
		{"192.0.2.0/31", "192.0.2.0,192.0.2.1"},                              // RFC 3021 point-to-point: both usable
		{"192.0.2.7/32", "192.0.2.7"},                                        // single host
		{"2001:db8::/126", "2001:db8::,2001:db8::1,2001:db8::2,2001:db8::3"}, // IPv6 has no broadcast
		{"192.0.2.1,192.0.2.0/30", "192.0.2.1,192.0.2.2"},                    // duplicates dropped, order kept
		{"255.255.255.254/31", "255.255.255.254,255.255.255.255"},            // end of address space
		{"::ffff:192.0.2.0/126", "192.0.2.1,192.0.2.2"},
	} {
		got, err := parseIPList(tc.in, "443")
		if err != nil {
			t.Errorf("parseIPList(%q): %v", tc.in, err)
			continue
		}
		if h := hostsOf(got); h != tc.want {
			t.Errorf("parseIPList(%q) = %s, want %s", tc.in, h, tc.want)
		}
		for _, g := range got {
			if g.port != "443" || g.network != "" {
				t.Errorf("parseIPList(%q): bad target %+v", tc.in, g)
			}
		}
	}
}

func TestParseIPListSizes(t *testing.T) {
	if got, err := parseIPList("10.0.0.0/16", "443"); err != nil || len(got) != 65534 {
		t.Errorf("/16: %d targets, %v", len(got), err)
	}
	if got, err := parseIPList("2001:db8::/112", "443"); err != nil || len(got) != 65536 {
		t.Errorf("v6 /112: %d targets, %v", len(got), err)
	}
	if _, err := parseIPList("10.0.0.0/16,10.1.0.0/16", "443"); err == nil {
		t.Error("two /16s: want too-many error")
	}
}

func TestParseIPListErrors(t *testing.T) {
	for _, in := range []string{
		"", ",", "example.com", "192.0.2.1:443", "192.0.2.0/33", "300.0.0.1",
		"10.0.0.0/15", "2001:db8::/64", "::ffff:0:0/90", "fe80::1%eth0/64",
	} {
		if got, err := parseIPList(in, "443"); err == nil {
			t.Errorf("parseIPList(%q) = %s, want error", in, hostsOf(got))
		}
	}
}
