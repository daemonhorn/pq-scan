package main

// Host-file parsing and IP family selection. These mirror the helpers in
// tlsscan (repo root, family.go/main.go) so both tools behave identically;
// they are copied rather than shared so tlsscan stays untouched.

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
)

// target is one host:port to scan.
type target struct {
	host, port string
	network    string // "" (OS/Go chooses, the default), "tcp4" or "tcp6"
	tag        string // shown after the host in --dual-stack output: "v4" or "v6"
}

func (t target) dialNetwork() string {
	if t.network == "" {
		return "tcp"
	}
	return t.network
}

func (t target) addr() string { return net.JoinHostPort(t.host, t.port) }

func (t target) String() string {
	hp := t.host + ":" + t.port
	if strings.Contains(t.host, ":") {
		hp = t.addr()
	}
	if t.tag != "" {
		hp += " [" + t.tag + "]"
	}
	return hp
}

// parseHosts reads one host per line: "host", "host:port" or "[v6]:port".
// Blank lines and '#' comments are ignored. A host without a port gets port.
func parseHosts(f *os.File, port string) ([]target, error) {
	var out []target
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		t := target{host: strings.Trim(line, "[]"), port: port}
		if h, p, err := net.SplitHostPort(line); err == nil {
			t = target{host: h, port: p}
		}
		out = append(out, t)
	}
	return out, sc.Err()
}

type ipMode int

const (
	ipDefault ipMode = iota
	ipV4Only
	ipV6Only
	ipDualStack
)

func pickIPMode(v4, v6, dual bool) (ipMode, error) {
	n := 0
	for _, b := range []bool{v4, v6, dual} {
		if b {
			n++
		}
	}
	switch {
	case n > 1:
		return ipDefault, errors.New("-4, -6 and --dual-stack are mutually exclusive")
	case v4:
		return ipV4Only, nil
	case v6:
		return ipV6Only, nil
	case dual:
		return ipDualStack, nil
	}
	return ipDefault, nil
}

func ipVersion(addr string) int {
	ip := net.ParseIP(addr)
	switch {
	case ip == nil:
		return 0
	case ip.To4() != nil:
		return 4
	}
	return 6
}

// applyIPMode returns the targets to scan under mode. Default mode returns
// them untouched. IP-literal hosts only ever use their own family.
func applyIPMode(in []target, mode ipMode) []target {
	if mode == ipDefault {
		return in
	}
	out := make([]target, 0, 2*len(in))
	for _, t := range in {
		switch mode {
		case ipV4Only:
			t.network = "tcp4"
			out = append(out, t)
		case ipV6Only:
			t.network = "tcp6"
			out = append(out, t)
		case ipDualStack:
			switch ipVersion(t.host) {
			case 4:
				t.network, t.tag = "tcp4", "v4"
				out = append(out, t)
			case 6:
				t.network, t.tag = "tcp6", "v6"
				out = append(out, t)
			default:
				v4, v6 := t, t
				v4.network, v4.tag = "tcp4", "v4"
				v6.network, v6.tag = "tcp6", "v6"
				out = append(out, v4, v6)
			}
		}
	}
	return out
}

// familyErr rewrites Go's "no suitable address" failure when a family was forced.
func familyErr(t target, msg string) string {
	if !strings.Contains(msg, "no suitable address found") {
		return msg
	}
	want := map[string]int{"tcp4": 4, "tcp6": 6}[t.network]
	if want == 0 {
		return msg
	}
	if v := ipVersion(t.host); v != 0 && v != want {
		return fmt.Sprintf("IPv%d literal; cannot connect over IPv%d", v, want)
	}
	if want == 4 {
		return "no IPv4 address (no A record)"
	}
	return "no IPv6 address (no AAAA record)"
}
