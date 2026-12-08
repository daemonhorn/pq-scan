package main

// -target lists. sshscan/targets.go is a copy of this file; keep them in step.

import (
	"errors"
	"flag"
	"fmt"
	"iter"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
)

// maxV4PrefixBits caps an IPv4 prefix at a /16 (65536 addresses). IPv6
// prefixes are not capped: a /48 is accepted and its addresses are produced
// lazily, one at a time, so nothing is held in memory.
const maxV4PrefixBits = 16

// targetItem is one parsed -target item: a single target, or a prefix whose
// addresses are scanned on port.
type targetItem struct {
	single target
	prefix netip.Prefix // valid only for a prefix item
	port   string
}

func (it targetItem) isPrefix() bool { return it.prefix.IsValid() }

// skipEnds reports whether the network and broadcast addresses of an IPv4
// prefix shorter than /31 are skipped.
func (it targetItem) skipEnds() bool {
	return it.prefix.Addr().Is4() && it.prefix.Bits() < 31
}

// covers reports whether the prefix item scans address a on port.
func (it targetItem) covers(a netip.Addr, port string) bool {
	if !it.isPrefix() || it.port != port || !it.prefix.Contains(a) {
		return false
	}
	return !it.skipEnds() || (a != it.prefix.Addr() && it.prefix.Contains(a.Next()))
}

// parseTargetSeq parses a -target value: a comma-separated list of hostnames,
// IPv4 or IPv6 addresses, and CIDR prefixes. Every target is scanned on port;
// items cannot carry their own. Host bits in a prefix are
// ignored (10.0.0.7/24 means 10.0.0.0/24). In IPv4 prefixes shorter than /31
// the network and broadcast addresses are skipped. Every item is validated
// before anything is returned; the targets themselves are produced lazily, in
// input order, with duplicates dropped.
func parseTargetSeq(s, port string) (iter.Seq[target], error) {
	var items []targetItem
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			p, err := parsePrefix(item)
			if err != nil {
				return nil, err
			}
			items = append(items, targetItem{prefix: p, port: port})
			continue
		}
		t, err := parseTarget(item, port)
		if err != nil {
			return nil, err
		}
		items = append(items, targetItem{single: t})
	}
	if len(items) == 0 {
		return nil, errors.New("-target: no targets given")
	}
	return func(yield func(target) bool) {
		seen := map[target]bool{} // single targets already produced
		coveredBefore := func(i int, a netip.Addr, port string) bool {
			for _, prev := range items[:i] {
				if prev.covers(a, port) {
					return true
				}
			}
			return false
		}
		for i, it := range items {
			if !it.isPrefix() {
				t := it.single
				if seen[t] {
					continue
				}
				if a, err := netip.ParseAddr(t.host); err == nil && coveredBefore(i, a, t.port) {
					continue
				}
				seen[t] = true
				if !yield(t) {
					return
				}
				continue
			}
			p := it.prefix
			for a := p.Addr(); a.IsValid() && p.Contains(a); a = a.Next() {
				if !it.covers(a, it.port) || coveredBefore(i, a, it.port) {
					continue
				}
				t := target{host: a.String(), port: it.port}
				if seen[t] {
					continue
				}
				if !yield(t) {
					return
				}
			}
		}
	}, nil
}

// parseTargetList is parseTargetSeq collected into a slice.
func parseTargetList(s, port string) ([]target, error) {
	seq, err := parseTargetSeq(s, port)
	if err != nil {
		return nil, err
	}
	return slices.Collect(seq), nil
}

// parseTarget parses one hostname or IP address.
func parseTarget(item, port string) (target, error) {
	if err := rejectColonPort(item); err != nil {
		return target{}, fmt.Errorf("-target: %w", err)
	}
	if a, err := netip.ParseAddr(strings.Trim(item, "[]")); err == nil {
		return target{host: a.Unmap().String(), port: port}, nil
	}
	if !validHostname(item) {
		return target{}, fmt.Errorf("-target: %q is not a hostname, IP address or CIDR prefix", item)
	}
	return target{host: strings.ToLower(strings.TrimSuffix(item, ".")), port: port}, nil
}

// rejectColonPort refuses host:port: ports are given with --port.
func rejectColonPort(s string) error {
	if _, _, err := net.SplitHostPort(s); err == nil {
		return fmt.Errorf("%q: give the port with --port, not host:port", s)
	}
	return nil
}

// parseHostLine parses one hosts-file line, without its comment: "host", or
// "host --port N" to scan that host on a port other than port.
func parseHostLine(line, port string) (target, error) {
	f := strings.Fields(line)
	switch {
	case len(f) == 3 && f[1] == "--port":
		n, err := strconv.Atoi(f[2])
		if err == nil {
			port, err = portString(n)
		}
		if err != nil {
			return target{}, fmt.Errorf("%q is not a port number (1-65535)", f[2])
		}
	case len(f) != 1:
		return target{}, fmt.Errorf(`%q: want "host" or "host --port N"`, line)
	}
	if err := rejectColonPort(f[0]); err != nil {
		return target{}, err
	}
	return target{host: strings.Trim(f[0], "[]"), port: port}, nil
}

// validHostname reports whether s is a DNS name: dot-separated labels of
// letters, digits, hyphens and underscores, not starting or ending with a
// hyphen, with at least one letter somewhere (so 300.0.0.1 is rejected).
func validHostname(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return false
	}
	letter := false
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
				letter = true
			case c >= '0' && c <= '9', c == '-', c == '_':
			default:
				return false
			}
		}
	}
	return letter
}

// parsePrefix parses and masks a CIDR prefix. IPv4-mapped IPv6 prefixes
// become IPv4 prefixes; IPv4 prefixes larger than a /16 are rejected.
func parsePrefix(item string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(item)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("-target: %q is not a hostname, IP address or CIDR prefix", item)
	}
	if p.Addr().Is4In6() {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		if p.Bits() < 0 {
			return netip.Prefix{}, fmt.Errorf("-target: %q is not a valid IPv4-mapped prefix", item)
		}
	}
	p = p.Masked()
	if p.Addr().Is4() && 32-p.Bits() > maxV4PrefixBits {
		return netip.Prefix{}, fmt.Errorf("-target: %s is too large (IPv4 prefixes are limited to /%d)", p, 32-maxV4PrefixBits)
	}
	return p, nil
}

// portString validates --port.
func portString(n int) (string, error) {
	if n < 1 || n > 65535 {
		return "", fmt.Errorf("--port: %d is not a port number (1-65535)", n)
	}
	return strconv.Itoa(n), nil
}

// loadTargets returns the targets named by -target, or read from the -f
// hosts file. The two options are mutually exclusive. port is used for every
// target, except hosts-file lines with their own --port.
func loadTargets(hostsFile, targetList, port string) (iter.Seq[target], error) {
	set := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if set["f"] && set["target"] {
		return nil, errors.New("-f and -target are mutually exclusive")
	}
	if set["target"] {
		return parseTargetSeq(targetList, port)
	}
	f, err := os.Open(hostsFile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ts, err := parseHosts(f, port)
	if err != nil {
		return nil, err
	}
	return slices.Values(ts), nil
}

// withIPMode applies applyIPMode to each target of seq as it is produced.
func withIPMode(seq iter.Seq[target], mode ipMode) iter.Seq[target] {
	return func(yield func(target) bool) {
		for t := range seq {
			for _, u := range applyIPMode([]target{t}, mode) {
				if !yield(u) {
					return
				}
			}
		}
	}
}

// scanOrdered scans every target of seq with conc workers and passes each
// result to emit in input order, as soon as it and all earlier results are
// ready. At most a few times conc targets are in flight, so seq may be huge.
func scanOrdered[R any](seq iter.Seq[target], conc int, scan func(target) R, emit func(R)) {
	type job struct {
		t   target
		out chan R
	}
	jobs := make(chan job)
	pending := make(chan chan R, 4*conc)
	for range conc {
		go func() {
			for j := range jobs {
				j.out <- scan(j.t)
			}
		}()
	}
	go func() {
		for t := range seq {
			out := make(chan R, 1)
			pending <- out
			jobs <- job{t, out}
		}
		close(jobs)
		close(pending)
	}()
	for out := range pending {
		emit(<-out)
	}
}
