package main

import (
	"slices"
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

func TestParseTargetList(t *testing.T) {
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
		{"192.0.2.0/30,192.0.2.0/29", "192.0.2.1,192.0.2.2,192.0.2.3,192.0.2.4,192.0.2.5,192.0.2.6"}, // overlap dropped
		{"192.0.2.0/30,192.0.2.0", "192.0.2.1,192.0.2.2,192.0.2.0"},                                  // a skipped end can still be named
		{"2001:db8::/127,2001:db8::1", "2001:db8::,2001:db8::1"},
		{"example.com", "example.com"},
		{"Example.COM.", "example.com"},                    // normalized
		{"example.com,192.0.2.1", "example.com,192.0.2.1"}, // names and addresses mixed
		{"example.com,EXAMPLE.com", "example.com"},         // duplicates dropped
		{"_dmarc.example-1.co.uk", "_dmarc.example-1.co.uk"},
		{"localhost", "localhost"},
	} {
		got, err := parseTargetList(tc.in, "443")
		if err != nil {
			t.Errorf("parseTargetList(%q): %v", tc.in, err)
			continue
		}
		if h := hostsOf(got); h != tc.want {
			t.Errorf("parseTargetList(%q) = %s, want %s", tc.in, h, tc.want)
		}
		for _, g := range got {
			if g.port != "443" || g.network != "" {
				t.Errorf("parseTargetList(%q): bad target %+v", tc.in, g)
			}
		}
	}
}

func TestParseTargetListSizes(t *testing.T) {
	if got, err := parseTargetList("10.0.0.0/16", "443"); err != nil || len(got) != 65534 {
		t.Errorf("/16: %d targets, %v", len(got), err)
	}
	if got, err := parseTargetList("2001:db8::/112", "443"); err != nil || len(got) != 65536 {
		t.Errorf("v6 /112: %d targets, %v", len(got), err)
	}
	if got, err := parseTargetList("10.0.0.0/16,10.1.0.0/16", "443"); err != nil || len(got) != 2*65534 {
		t.Errorf("two /16s: %d targets, %v", len(got), err)
	}
}

func TestParseTargetListErrors(t *testing.T) {
	for _, in := range []string{
		"", ",", "192.0.2.0/33", "300.0.0.1", "10.0.0.0/15",
		"::ffff:0:0/90", "fe80::1%eth0/64", "-bad.example", "bad-.example", "a..b",
		"exa mple.com", "https://example.com", "example.com:", "example.com:0",
		"example.com:99999", "example.com:https", "2001:db8::1:443:x", "[2001:db8::1]:",
		"example.com/24",
	} {
		if got, err := parseTargetList(in, "443"); err == nil {
			t.Errorf("parseTargetList(%q) = %s, want error", in, hostsOf(got))
		}
	}
}

func TestParseTargetListPorts(t *testing.T) {
	for _, tc := range []struct{ in, host, port string }{
		{"example.com", "example.com", "443"},
		{"example.com:8443", "example.com", "8443"},
		{"192.0.2.1:8443", "192.0.2.1", "8443"},
		{"[2001:db8::1]:8443", "2001:db8::1", "8443"},
		{"[::ffff:192.0.2.1]:8443", "192.0.2.1", "8443"},
		{"2001:db8::1", "2001:db8::1", "443"},
	} {
		got, err := parseTargetList(tc.in, "443")
		if err != nil || len(got) != 1 || got[0].host != tc.host || got[0].port != tc.port {
			t.Errorf("parseTargetList(%q) = %+v, %v; want %s port %s", tc.in, got, err, tc.host, tc.port)
		}
	}
	got, err := parseTargetList("example.com,example.com:443,example.com:8443", "443")
	if err != nil || len(got) != 2 {
		t.Errorf("same host, two ports: %+v, %v; want 2 targets", got, err)
	}
}

func TestParseTargetSeqLargeV6(t *testing.T) {
	// A /48 (2^80 addresses) is accepted and produced lazily.
	seq, err := parseTargetSeq("example.com,2001:db8:1::/48", "443")
	if err != nil {
		t.Fatal(err)
	}
	var got []target
	for tg := range seq {
		got = append(got, tg)
		if len(got) == 4 {
			break
		}
	}
	if h := hostsOf(got); h != "example.com,2001:db8:1::,2001:db8:1::1,2001:db8:1::2" {
		t.Errorf("first targets = %s", h)
	}
	for _, in := range []string{"2001:db8::/32", "::/0", "fe80::/10"} {
		if _, err := parseTargetSeq(in, "443"); err != nil {
			t.Errorf("parseTargetSeq(%q): %v", in, err)
		}
	}
}

func TestScanOrdered(t *testing.T) {
	seq, err := parseTargetSeq("2001:db8::/120", "443")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	scanOrdered(seq, 7, func(tg target) string { return tg.host }, func(h string) { got = append(got, h) })
	want := hostsOf(slices.Collect(seq))
	if strings.Join(got, ",") != want || len(got) != 256 {
		t.Errorf("scanOrdered out of order or incomplete: %d results", len(got))
	}
}
