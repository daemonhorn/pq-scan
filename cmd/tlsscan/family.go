package main

import (
	"errors"
	"fmt"
	"strings"
)

// ipMode selects which IP address families are scanned.
type ipMode int

const (
	ipDefault   ipMode = iota // the OS / Go dialer chooses (unchanged default)
	ipV4Only                  // -4
	ipV6Only                  // -6
	ipDualStack               // --dual-stack: scan every host over both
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

// applyIPMode returns the targets to scan under mode. Default mode returns
// them untouched. Literal IP hosts only ever use their own family, so
// --dual-stack does not scan an IPv4 literal over IPv6 (or vice versa).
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
				continue
			case 6:
				t.network, t.tag = "tcp6", "v6"
				out = append(out, t)
				continue
			}
			v4, v6 := t, t
			v4.network, v4.tag = "tcp4", "v4"
			v6.network, v6.tag = "tcp6", "v6"
			out = append(out, v4, v6)
		}
	}
	return out
}

// familyErr rewrites Go's "no suitable address" dial failure when a family was
// forced, so the reason reads clearly: a literal of the other family, or a
// host with no AAAA (or A) record.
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
