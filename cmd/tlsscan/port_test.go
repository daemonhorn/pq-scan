package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestPortString(t *testing.T) {
	for _, n := range []int{1, 443, 8443, 65535} {
		if _, err := portString(n); err != nil {
			t.Errorf("portString(%d): %v", n, err)
		}
	}
	if got, _ := portString(8443); got != "8443" {
		t.Errorf("portString(8443) = %q", got)
	}
	for _, n := range []int{0, -1, 65536} {
		if _, err := portString(n); err == nil {
			t.Errorf("portString(%d) accepted", n)
		}
	}
}

// --port replaces the default only: an explicit host:port still wins.
func TestPortDefaultForHostsFileAndTargets(t *testing.T) {
	p := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(p, []byte("example.com\nfoo.org:9443\n[2001:db8::1]\n"), 0o644)
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := parseHosts(f, "8443")
	if err != nil {
		t.Fatal(err)
	}
	want := []target{{host: "example.com", port: "8443"}, {host: "foo.org", port: "9443"}, {host: "2001:db8::1", port: "8443"}}
	if !slices.Equal(got, want) {
		t.Errorf("parseHosts = %v, want %v", got, want)
	}

	got, err = parseTargetList("a.example,b.example:9443,192.0.2.0/31", "8443")
	if err != nil {
		t.Fatal(err)
	}
	want = []target{{host: "a.example", port: "8443"}, {host: "b.example", port: "9443"}, {host: "192.0.2.0", port: "8443"}, {host: "192.0.2.1", port: "8443"}}
	if !slices.Equal(got, want) {
		t.Errorf("parseTargetList = %v, want %v", got, want)
	}
}
