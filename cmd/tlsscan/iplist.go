package main

// -ip target lists. sshscan/iplist.go is a copy of this file; keep them in step.

import (
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

// maxIPTargets caps how many addresses one -ip value may expand to (a /16).
const maxIPTargets = 65536

// parseIPList expands an -ip value: a comma-separated list of IPv4 or IPv6
// addresses and CIDR prefixes, each scanned on port. Host bits in a prefix
// are ignored (10.0.0.7/24 means 10.0.0.0/24). In IPv4 prefixes shorter than
// /31 the network and broadcast addresses are skipped. Duplicates are dropped
// and the input order is kept.
func parseIPList(s, port string) ([]target, error) {
	var out []target
	seen := map[netip.Addr]bool{}
	add := func(a netip.Addr) error {
		if seen[a] {
			return nil
		}
		if len(out) >= maxIPTargets {
			return fmt.Errorf("-ip expands to more than %d addresses", maxIPTargets)
		}
		seen[a] = true
		out = append(out, target{host: a.String(), port: port})
		return nil
	}
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if !strings.Contains(item, "/") {
			a, err := netip.ParseAddr(strings.Trim(item, "[]"))
			if err != nil {
				return nil, fmt.Errorf("-ip: %q is not an IP address or CIDR prefix", item)
			}
			if err := add(a.Unmap()); err != nil {
				return nil, err
			}
			continue
		}
		p, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, fmt.Errorf("-ip: %q is not an IP address or CIDR prefix", item)
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			if p.Bits() < 0 {
				return nil, fmt.Errorf("-ip: %q is not a valid IPv4-mapped prefix", item)
			}
		}
		p = p.Masked()
		if p.Addr().BitLen()-p.Bits() > 16 {
			return nil, fmt.Errorf("-ip: %s is too large (more than %d addresses)", p, maxIPTargets)
		}
		skipEnds := p.Addr().Is4() && p.Bits() < 31
		for a := p.Addr(); a.IsValid() && p.Contains(a); a = a.Next() {
			if skipEnds && (a == p.Addr() || !p.Contains(a.Next())) {
				continue
			}
			if err := add(a); err != nil {
				return nil, err
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("-ip: no addresses given")
	}
	return out, nil
}

// loadTargets returns the targets named by -ip, or read from the -f hosts
// file. The two options are mutually exclusive.
func loadTargets(hostsFile, ipList, port string) ([]target, error) {
	set := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if set["f"] && set["ip"] {
		return nil, errors.New("-f and -ip are mutually exclusive")
	}
	if set["ip"] {
		return parseIPList(ipList, port)
	}
	f, err := os.Open(hostsFile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseHosts(f)
}
