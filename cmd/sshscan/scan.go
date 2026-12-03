package main

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// result is everything learned about one target.
type result struct {
	t      target
	err    error
	probe  *probeResult
	pq     []string // advertised PQ key exchange methods, server order
	pqPref bool     // the server's most preferred key exchange is post-quantum
	cnsa1  *report
	cnsa2  *report
}

type scanner struct {
	timeout      time.Duration
	cnsa1, cnsa2 bool
}

func (s *scanner) scan(ctx context.Context, t target) result {
	r := result{t: t}
	p, err := probe(ctx, t, s.timeout)
	if err != nil {
		r.err = err
		return r
	}
	r.probe = p
	kex := cleanKex(p.init.Kex)
	for _, k := range kex {
		if isPQKex(k) {
			r.pq = append(r.pq, k)
		}
	}
	r.pqPref = len(kex) > 0 && isPQKex(kex[0])
	if s.cnsa1 {
		r.cnsa1 = gradeServer(p, 1)
	}
	if s.cnsa2 {
		r.cnsa2 = gradeServer(p, 2)
	}
	return r
}

// software returns the banner's software token: "SSH-2.0-OpenSSH_10.0p2 Debian"
// becomes "OpenSSH_10.0p2".
func software(banner string) string {
	b := strings.TrimPrefix(banner, "SSH-")
	if i := strings.Index(b, "-"); i >= 0 {
		b = b[i+1:]
	}
	if i := strings.IndexByte(b, ' '); i >= 0 {
		b = b[:i]
	}
	return truncate(b, 28)
}

func (r result) summary() string {
	if r.err != nil {
		return fmt.Sprintf("%-32s ERROR %s", r.t, familyErr(r.t, shortErr(r.err)))
	}
	pq := "PQ=no"
	if len(r.pq) > 0 {
		pq = "PQ=yes (" + r.pq[0] + ")"
	}
	line := fmt.Sprintf("%-32s %-28s %-40s", r.t, software(r.probe.banner), pq)
	if r.cnsa1 != nil {
		line += "  CNSA1=" + r.cnsa1.short()
	}
	if r.cnsa2 != nil {
		line += "  CNSA2=" + r.cnsa2.short()
	}
	return strings.TrimRight(line, " ")
}

func (r result) verbose() string {
	var b strings.Builder
	b.WriteString(r.summary() + "\n")
	if r.err != nil {
		return b.String()
	}
	p, in := r.probe, r.probe.init
	fmt.Fprintf(&b, "    address:       %s (IPv%d)\n", p.addr, ipVersion(p.addr))
	fmt.Fprintf(&b, "    banner:        %s\n", p.banner)
	kex := cleanKex(in.Kex)
	fmt.Fprintf(&b, "    kex:           %s\n", strings.Join(kex, ", "))
	if len(r.pq) > 0 {
		pref := "not preferred"
		if r.pqPref {
			pref = "preferred (first in server order)"
		}
		fmt.Fprintf(&b, "    pq kex:        %s [%s]\n", strings.Join(r.pq, ", "), pref)
	}
	fmt.Fprintf(&b, "    host keys:     %s\n", strings.Join(in.HostKey, ", "))
	switch {
	case p.rsaBits > 0:
		fmt.Fprintf(&b, "    rsa key:       %d bits\n", p.rsaBits)
	case p.rsaNote != "":
		fmt.Fprintf(&b, "    rsa key:       not measured: %s\n", p.rsaNote)
	}
	fmt.Fprintf(&b, "    ciphers:       %s\n", strings.Join(union(in.EncC2S, in.EncS2C), ", "))
	fmt.Fprintf(&b, "    macs:          %s\n", strings.Join(union(in.MacC2S, in.MacS2C), ", "))
	for _, rep := range []*report{r.cnsa1, r.cnsa2} {
		if rep == nil {
			continue
		}
		for _, k := range rep.checks {
			fmt.Fprintf(&b, "    cnsa%d %-8s %-5s %s\n", rep.profile, k.name+":", k.g, k.note)
		}
	}
	return b.String()
}
