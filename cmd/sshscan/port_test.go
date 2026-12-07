package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestPortString(t *testing.T) {
	if got, err := portString(2222); err != nil || got != "2222" {
		t.Errorf("portString(2222) = %q, %v", got, err)
	}
	for _, n := range []int{0, -1, 65536} {
		if _, err := portString(n); err == nil {
			t.Errorf("portString(%d) accepted", n)
		}
	}
}

// --port replaces the default only: an explicit host:port still wins.
func TestPortDefaultForHostsFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(p, []byte("example.com\nfoo.org:22\n[2001:db8::1]\n"), 0o644)
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := parseHosts(f, "2222")
	if err != nil {
		t.Fatal(err)
	}
	want := []target{{host: "example.com", port: "2222"}, {host: "foo.org", port: "22"}, {host: "2001:db8::1", port: "2222"}}
	if !slices.Equal(got, want) {
		t.Errorf("parseHosts = %v, want %v", got, want)
	}
}
