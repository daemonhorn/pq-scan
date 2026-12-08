package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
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

func readHosts(t *testing.T, content, port string) ([]target, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	return parseHosts(f, port)
}

// A hosts-file line is "host" or "host --port N"; --port on a line wins over the
// run's --port.
func TestPortInHostsFile(t *testing.T) {
	got, err := readHosts(t, "example.com\nfoo.org --port 9443 # comment\n[2001:db8::1]\n2001:db8::2\t--port\t22\n", "8443")
	if err != nil {
		t.Fatal(err)
	}
	want := []target{{host: "example.com", port: "8443"}, {host: "foo.org", port: "9443"},
		{host: "2001:db8::1", port: "8443"}, {host: "2001:db8::2", port: "22"}}
	if !slices.Equal(got, want) {
		t.Errorf("parseHosts = %v, want %v", got, want)
	}
}

func TestBadHostsLines(t *testing.T) {
	for _, line := range []string{
		"foo.org:9443", "192.0.2.1:22", "[2001:db8::1]:9443", "foo.org:9443 --port 22",
		"foo.org --port", "foo.org --port 0", "foo.org --port 65536", "foo.org --port https",
		"foo.org 9443", "foo.org --port 22 extra", "--port 22",
	} {
		got, err := readHosts(t, "ok.example\n"+line+"\n", "443")
		if err == nil {
			t.Errorf("%q: parseHosts = %v, want error", line, got)
		} else if !strings.Contains(err.Error(), ":2: ") {
			t.Errorf("%q: error %q does not name line 2", line, err)
		}
	}
}

// The colon form is rejected, and the error says what to use instead.
func TestNoColonPorts(t *testing.T) {
	for _, in := range []string{"foo.org:9443", "192.0.2.1:9443", "[2001:db8::1]:9443"} {
		if got, err := parseTargetList(in, "443"); err == nil || !strings.Contains(err.Error(), "--port") {
			t.Errorf("parseTargetList(%q) = %v, %v; want an error naming --port", in, got, err)
		}
		if got, err := readHosts(t, in+"\n", "443"); err == nil || !strings.Contains(err.Error(), "--port") {
			t.Errorf("parseHosts(%q) = %v, %v; want an error naming --port", in, got, err)
		}
	}
}

func TestPortForTargets(t *testing.T) {
	got, err := parseTargetList("a.example,[2001:db8::1],192.0.2.0/31", "8443")
	if err != nil {
		t.Fatal(err)
	}
	want := []target{{host: "a.example", port: "8443"}, {host: "2001:db8::1", port: "8443"},
		{host: "192.0.2.0", port: "8443"}, {host: "192.0.2.1", port: "8443"}}
	if !slices.Equal(got, want) {
		t.Errorf("parseTargetList = %v, want %v", got, want)
	}
}
