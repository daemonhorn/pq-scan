package main

// CNSA grading of an SSH server's advertised algorithms, against the
// algorithm tables in NSA "Immediate Actions to Push Toward Post-Quantum"
// (PP-26-4956): Table II (CNSA 1.0) and Table I (CNSA 2.0). The advisory has no
// SSH-specific rules, so the mapping of those tables onto SSH algorithm names is
// documented in the README. The PASS/WARN/FAIL scheme matches tlsscan.

import (
	"fmt"
	"strings"
)

type grade int

const (
	gPass grade = iota
	gWarn
	gFail
)

func (g grade) String() string { return [...]string{"PASS", "WARN", "FAIL"}[g] }

type check struct {
	name string
	g    grade
	note string
}

// profile is the CNSA suite graded against: 1 or 2.
type profile int

func (p profile) String() string { return fmt.Sprintf("CNSA %d.0", int(p)) }

type report struct {
	profile profile
	checks  []check
}

func (r *report) add(name string, g grade, format string, a ...any) {
	r.checks = append(r.checks, check{name, g, fmt.Sprintf(format, a...)})
}

func (r *report) overall() grade {
	worst := gPass
	for _, k := range r.checks {
		worst = max(worst, k.g)
	}
	return worst
}

// short renders "PASS", "WARN[cipher]" or "FAIL[kex,hostkey]".
func (r *report) short() string {
	o := r.overall()
	if o == gPass {
		return "PASS"
	}
	var names []string
	for _, k := range r.checks {
		if k.g == o {
			names = append(names, k.name)
		}
	}
	return o.String() + "[" + strings.Join(names, ",") + "]"
}

// cleanKex drops the pseudo-algorithms (ext-info-*, kex-strict-*) that
// servers and clients put in the kex list to signal extensions.
func cleanKex(kex []string) []string {
	var out []string
	for _, k := range kex {
		if strings.HasPrefix(k, "ext-info-") || strings.HasPrefix(k, "kex-strict-") {
			continue
		}
		out = append(out, k)
	}
	return out
}

// isPQKex reports whether a key exchange method is post-quantum or hybrid.
// Names follow draft-ietf-sshm-mlkem-hybrid-kex (mlkem768x25519-sha256,
// mlkem768nistp256-sha256, mlkem1024nistp384-sha384) and OpenSSH's
// sntrup761x25519-sha512[@openssh.com].
func isPQKex(k string) bool {
	return strings.HasPrefix(k, "mlkem") || strings.HasPrefix(k, "sntrup") || strings.HasPrefix(k, "kyber")
}

func isMLKEM1024(k string) bool { return strings.HasPrefix(k, "mlkem1024") }

// classicalKex classifies a classical method against CNSA 1.0 (Table II).
// approved: ECDH P-384 or DH >= 3072 bits with SHA-2. warn: outside Table II
// but not broken, or not verifiable from the name. Anything else is non-approved.
func classicalKex(k string) (approved, warn bool) {
	switch k {
	case "ecdh-sha2-nistp384":
		return true, false
	case "ecdh-sha2-nistp521": // Table II specifies P-384
		return false, true
	case "diffie-hellman-group15-sha512", "diffie-hellman-group16-sha512",
		"diffie-hellman-group17-sha512", "diffie-hellman-group18-sha512": // 3072..8192-bit MODP
		return true, false
	case "diffie-hellman-group-exchange-sha256": // modulus size is negotiated; not visible
		return false, true
	}
	return false, false
}

// hostKey is one advertised host key algorithm with the key facts we know.
type hostKeyInfo struct {
	alg     string
	rsaBits int // for rsa-sha2-* / ssh-rsa: 0 = unknown
}

// gradeHostKey grades one advertised host key algorithm.
func gradeHostKey(alg string, rsaBits int, p profile) (grade, string) {
	base := strings.TrimSuffix(alg, "-cert-v01@openssh.com")
	classical := func(g grade, note string) (grade, string) {
		if p == 2 && g == gPass {
			return gWarn, note + " (classical; CNSA 2.0 requires ML-DSA-87)"
		}
		return g, note
	}
	switch {
	case strings.Contains(base, "mldsa87") || strings.Contains(base, "ml-dsa-87"):
		if p == 1 {
			return gWarn, alg + " (post-quantum; outside CNSA 1.0)"
		}
		return gPass, alg
	case strings.Contains(base, "mldsa") || strings.Contains(base, "ml-dsa"):
		return gFail, alg + " (only ML-DSA-87 approved)"
	case base == "ecdsa-sha2-nistp384" || base == "x509v3-ecdsa-sha2-nistp384":
		return classical(gPass, alg)
	case base == "ecdsa-sha2-nistp521" || base == "x509v3-ecdsa-sha2-nistp521":
		if p == 1 {
			return gWarn, alg + " (CNSA 1.0 Table II specifies P-384)"
		}
		return classical(gPass, alg)
	case base == "rsa-sha2-512":
		switch {
		case rsaBits >= 3072:
			return classical(gPass, fmt.Sprintf("%s (RSA-%d)", alg, rsaBits))
		case rsaBits >= 2048 && p == 1:
			return gWarn, fmt.Sprintf("%s (RSA-%d: 2048 is legacy-support only; need 3072)", alg, rsaBits)
		case rsaBits > 0:
			return gFail, fmt.Sprintf("%s (RSA-%d too small; need 3072)", alg, rsaBits)
		}
		return gWarn, alg + " (RSA key size not measured)"
	case base == "rsa-sha2-256":
		return gFail, alg + " (SHA-256 signature; need SHA-512)"
	case base == "ssh-rsa":
		return gFail, alg + " (SHA-1 signature)"
	case strings.Contains(base, "ed25519"):
		return gFail, alg + " (EdDSA not approved)"
	case strings.Contains(base, "ecdsa-sha2-nistp256"):
		return gFail, alg + " (only P-384 approved)"
	case strings.Contains(base, "ssh-dss"):
		return gFail, alg + " (DSA not approved)"
	}
	return gFail, alg + " (unrecognized)"
}

var approvedCiphers = map[string]bool{"aes256-gcm@openssh.com": true, "aes256-ctr": true}
var approvedMACs = map[string]bool{"hmac-sha2-512": true, "hmac-sha2-512-etm@openssh.com": true}

func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range [][]string{a, b} {
		for _, s := range l {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

func list(items []string) string {
	if len(items) > 4 {
		return strings.Join(items[:4], ", ") + fmt.Sprintf(" +%d more", len(items)-4)
	}
	return strings.Join(items, ", ")
}

// gradeAlgSet grades a cipher or MAC list: no approved entry fails, approved
// plus others warns (do not leave non-approved defaults on), only approved passes.
func gradeAlgSet(r *report, name string, have []string, approved map[string]bool, what string) {
	var ok, extra []string
	for _, a := range have {
		if approved[a] {
			ok = append(ok, a)
		} else {
			extra = append(extra, a)
		}
	}
	switch {
	case len(ok) == 0:
		r.add(name, gFail, "no approved %s advertised (need %s)", what, approvedList(approved))
	case len(extra) > 0:
		r.add(name, gWarn, "%s accepted, but also enabled: %s", list(ok), list(extra))
	default:
		r.add(name, gPass, "only %s", list(ok))
	}
}

func approvedList(m map[string]bool) string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	// stable order
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return strings.Join(out, " or ")
}

// grade evaluates a probe result against one CNSA profile.
func gradeServer(res *probeResult, p profile) *report {
	r := &report{profile: p}
	in := res.init

	// ver
	switch {
	case strings.HasPrefix(res.banner, "SSH-2.0-"):
		r.add("ver", gPass, "SSH-2.0 only")
	case strings.HasPrefix(res.banner, "SSH-1.99-"):
		r.add("ver", gFail, "SSH-1.99 banner: server also accepts SSH protocol 1")
	default:
		r.add("ver", gFail, "unsupported protocol banner %q", truncate(res.banner, 30))
	}

	kex := cleanKex(in.Kex)

	// kex and kexweak
	var pq1024, pqOther, approved, warns, bad []string
	for _, k := range kex {
		switch {
		case isMLKEM1024(k):
			pq1024 = append(pq1024, k)
		case isPQKex(k):
			pqOther = append(pqOther, k)
		default:
			ap, w := classicalKex(k)
			switch {
			case ap:
				approved = append(approved, k)
			case w:
				warns = append(warns, k)
			default:
				bad = append(bad, k)
			}
		}
	}
	if p == 1 {
		switch {
		case len(approved) > 0:
			r.add("kex", gPass, "%s accepted", list(approved))
		case contains(warns, "ecdh-sha2-nistp521"):
			r.add("kex", gWarn, "ecdh-sha2-nistp521 only; Table II specifies P-384")
		default:
			r.add("kex", gFail, "no ecdh-sha2-nistp384 or DH group >= 3072 advertised")
		}
		switch {
		case len(bad) > 0:
			r.add("kexweak", gFail, "advertises non-approved: %s", list(bad))
		case len(warns) > 0:
			r.add("kexweak", gWarn, "advertises unverifiable/outside Table II: %s", list(warns))
		default:
			r.add("kexweak", gPass, "no non-approved classical key exchange")
		}
	} else {
		switch {
		case len(pq1024) > 0:
			r.add("kex", gPass, "ML-KEM-1024 accepted (%s)", list(pq1024))
		case len(pqOther) > 0:
			r.add("kex", gFail, "PQ via %s only (not ML-KEM-1024)", list(pqOther))
		default:
			r.add("kex", gFail, "classical key exchange only; CNSA 2.0 requires ML-KEM-1024")
		}
		var weak []string
		weak = append(append(append(append(weak, pqOther...), approved...), warns...), bad...)
		if len(weak) > 0 {
			r.add("kexweak", gFail, "advertises non-ML-KEM-1024: %s", list(weak))
		} else {
			r.add("kexweak", gPass, "only ML-KEM-1024 methods advertised")
		}
	}

	// hostkey: worst of every advertised algorithm
	worst, note := gPass, ""
	for _, a := range in.HostKey {
		g, n := gradeHostKey(a, res.rsaBits, p)
		if g > worst {
			worst, note = g, n
		}
	}
	if len(in.HostKey) == 0 {
		r.add("hostkey", gFail, "no host key algorithms advertised")
	} else if worst == gPass {
		r.add("hostkey", gPass, "%s", list(in.HostKey))
	} else {
		if res.rsaBits == 0 && res.rsaNote != "" && strings.Contains(note, "RSA key size") {
			note += ": " + res.rsaNote
		}
		r.add("hostkey", worst, "%s", note)
	}

	gradeAlgSet(r, "cipher", union(in.EncC2S, in.EncS2C), approvedCiphers, "cipher")
	gradeAlgSet(r, "mac", union(in.MacC2S, in.MacS2C), approvedMACs, "MAC")
	return r
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
