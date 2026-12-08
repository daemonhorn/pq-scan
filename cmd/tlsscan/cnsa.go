package main

// --cnsa-v1 / --cnsa-v2 grade each host against the externally observable
// criteria in NSA "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956,
// Dec 2026), using the algorithm table for the chosen suite:
//
//	CNSA 1.0 (Table II): AES-256, ECDH/ECDSA P-384, SHA-384, RSA/DH >= 3072.
//	                     TLS 1.2 is acceptable; no PQC required.
//	CNSA 2.0 (Table I):  AES-256, ML-KEM-1024, ML-DSA-87, SHA-384/512.
//	                     TLS 1.3 only; classical key exchange/certs never pass.
//
// Checks:
//
//	ver    §2   protocol version; TLS 1.0/1.1 must be rejected
//	kex    §2   key exchange group
//	groups §2/§5 weaker groups removed / no non-approved defaults left on
//	suite  App. AES-256-GCM-SHA384
//	cert   §3/§4 key type/size and signature hash across the chain
//
// Everything else in the advisory (inventory, IPsec/SSH, code signing, vendor
// engagement, mitigation plans, live traffic detection) is organizational or
// not observable from a remote TLS handshake and is out of scope.

import (
	"bytes"
	"context"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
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

// profile selects which CNSA suite a report grades against.
type profile int

const (
	cnsa1 profile = 1
	cnsa2 profile = 2
)

func (p profile) String() string { return fmt.Sprintf("CNSA %d.0", int(p)) }

type cnsaReport struct {
	profile profile
	checks  []check
}

func (c *cnsaReport) add(name string, g grade, format string, a ...any) {
	c.checks = append(c.checks, check{name, g, fmt.Sprintf(format, a...)})
}

func (c *cnsaReport) overall() grade {
	worst := gPass
	for _, k := range c.checks {
		if k.g > worst {
			worst = k.g
		}
	}
	return worst
}

// short renders e.g. "PASS", "WARN[ver]" or "FAIL[kex,groups,cert]".
func (c *cnsaReport) short() string {
	o := c.overall()
	if o == gPass {
		return "PASS"
	}
	var names []string
	for _, k := range c.checks {
		if k.g == o {
			names = append(names, k.name)
		}
	}
	return o.String() + "[" + strings.Join(names, ",") + "]"
}

// inconclusive reports whether a failed probe says nothing about the server's
// configuration (timeouts, dial failures) as opposed to a handshake refusal.
func inconclusive(err error) bool {
	var ne net.Error
	var oe *net.OpError
	return errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, errQUICClosed) ||
		(errors.As(err, &ne) && ne.Timeout()) ||
		(errors.As(err, &oe) && oe.Op == "dial")
}

func (s *scanner) gradeCNSA(ctx context.Context, t target, r *result, p profile) *cnsaReport {
	rep := &cnsaReport{profile: p}
	s.cnsaVersion(ctx, t, r, rep)
	s.cnsaKex(ctx, t, r, rep)
	s.cnsaGroups(ctx, t, r, rep)
	s.cnsaSuite(ctx, t, r, rep)
	cnsaCert(r, rep)
	return rep
}

func (s *scanner) cnsaVersion(ctx context.Context, t target, r *result, rep *cnsaReport) {
	legacy := s.handshake(ctx, t, hello{minV: tls.VersionTLS10, maxV: tls.VersionTLS11})
	switch {
	case legacy.ok():
		rep.add("ver", gFail, "accepts %s; remove TLS 1.0/1.1", versionName(legacy.state.Version))
	case inconclusive(legacy.err):
		rep.add("ver", gWarn, "TLS 1.0/1.1 probe inconclusive: %s", shortErr(legacy.err))
	case r.version == tls.VersionTLS13:
		rep.add("ver", gPass, "TLS1.3 negotiated; TLS 1.0/1.1 rejected")
	case r.version == tls.VersionTLS12 && rep.profile == cnsa1:
		rep.add("ver", gPass, "TLS1.2 negotiated (acceptable under CNSA 1.0); TLS 1.0/1.1 rejected")
	case r.version == tls.VersionTLS12:
		rep.add("ver", gFail, "TLS1.2 negotiated; CNSA 2.0 requires TLS 1.3")
	default:
		rep.add("ver", gFail, "%s negotiated", versionName(r.version))
	}
}

func (s *scanner) cnsaKex(ctx context.Context, t target, r *result, rep *cnsaReport) {
	if rep.profile == cnsa1 {
		// Table II: ECDH with P-384. PQC is not required by CNSA 1.0.
		p := s.tryGroups(ctx, t, r, []tls.CurveID{tls.CurveP384})
		switch {
		case p.ok():
			rep.add("kex", gPass, "ECDH P-384 accepted")
		case inconclusive(p.err):
			rep.add("kex", gWarn, "P-384 probe inconclusive: %s", shortErr(p.err))
		default:
			if q := s.tryGroups(ctx, t, r, []tls.CurveID{tls.CurveP521}); q.ok() {
				rep.add("kex", gWarn, "P-384 not accepted; P-521 is outside Table II")
			} else {
				rep.add("kex", gFail, "ECDH P-384 not accepted")
			}
		}
		return
	}

	// CNSA 2.0: ML-KEM-1024 (pure or hybrid with P-384).
	p := s.tryGroups(ctx, t, r, cnsa2Groups)
	if !p.ok() && !inconclusive(p.err) && r.version == tls.VersionTLS13 {
		// ML-KEM-1024 paired with X448, which Go cannot offer.
		switch x := s.probeGroups(ctx, t, []tls.CurveID{groupMLKEM1024X448}); {
		case x.accepted:
			rep.add("kex", gWarn, "ML-KEM-1024 only via MLKEM1024X448; X448 is not a CNSA algorithm")
			return
		case x.err != nil && inconclusive(x.err) && r.pq && r.pqGroup == groupMLKEM1024X448:
			rep.add("kex", gWarn, "MLKEM1024X448 probe inconclusive: %s", shortErr(x.err))
			return
		}
	}
	switch {
	case p.ok():
		rep.add("kex", gPass, "ML-KEM-1024 key exchange accepted (%s)", groupName(p.state.CurveID))
	case inconclusive(p.err):
		rep.add("kex", gWarn, "ML-KEM-1024 probe inconclusive: %s", shortErr(p.err))
	case r.pq:
		rep.add("kex", gFail, "PQ via %s only (%s); CNSA 2.0 requires ML-KEM-1024", groupName(r.pqGroup), mlkemLevel(r.pqGroup))
	default:
		if q := s.tryGroups(ctx, t, r, cnsa1Groups); q.ok() {
			rep.add("kex", gFail, "classical %s only; CNSA 2.0 requires ML-KEM-1024", groupName(q.state.CurveID))
		} else {
			rep.add("kex", gFail, "no ML-KEM-1024 or approved classical group accepted")
		}
	}
}

func (s *scanner) cnsaGroups(ctx context.Context, t target, r *result, rep *cnsaReport) {
	weak, okNote := weakGroupsV1, "X25519 and P-256 rejected (FFDHE not probed)"
	if rep.profile == cnsa2 {
		weak, okNote = weakGroupsV2, "only ML-KEM-1024 groups accepted (FFDHE not probed)"
	}
	p := s.tryGroups(ctx, t, r, weak)
	switch {
	case p.ok():
		rep.add("groups", gFail, "accepts non-approved group %s; remove it", groupName(p.state.CurveID))
		return
	case inconclusive(p.err):
		rep.add("groups", gWarn, "weak-group probe inconclusive: %s", shortErr(p.err))
		return
	}
	if rep.profile == cnsa2 && r.version == tls.VersionTLS13 {
		// The registered PQ groups Go cannot offer, seen via HelloRetryRequest.
		switch x := s.probeGroups(ctx, t, weakExtraGroupsV2); {
		case x.accepted:
			rep.add("groups", gFail, "accepts non-approved group %s; remove it", groupName(x.group))
			return
		case x.err != nil && inconclusive(x.err):
			rep.add("groups", gWarn, "extra-group probe inconclusive: %s", shortErr(x.err))
			return
		}
		switch x := s.probeGroups(ctx, t, []tls.CurveID{groupMLKEM1024X448}); {
		case x.accepted:
			rep.add("groups", gWarn, "also accepts MLKEM1024X448; X448 is not a CNSA algorithm")
			return
		case x.err != nil && inconclusive(x.err):
			rep.add("groups", gWarn, "MLKEM1024X448 probe inconclusive: %s", shortErr(x.err))
			return
		}
	}
	rep.add("groups", gPass, "%s", okNote)
}

// tls12AES256 are the CNSA 1.0 TLS 1.2 suites (AES-256-GCM, SHA-384, ECDHE).
var tls12AES256 = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384}

func (s *scanner) cnsaSuite(ctx context.Context, t target, r *result, rep *cnsaReport) {
	if r.version == tls.VersionTLS13 {
		_, ok, err := suiteProbe(ctx, t, []uint16{suiteAES256GCM}, s.timeout)
		if err != nil && inconclusive(err) {
			rep.add("suite", gWarn, "AES-256 probe inconclusive: %s", shortErr(err))
			return
		}
		if !ok {
			rep.add("suite", gFail, "TLS_AES_256_GCM_SHA384 not accepted")
			return
		}
		_, others, err := suiteProbe(ctx, t, []uint16{suiteAES128GCM, suiteChaCha20}, s.timeout)
		switch {
		case err == nil && others:
			rep.add("suite", gWarn, "TLS_AES_256_GCM_SHA384 accepted, but AES-128/ChaCha20 also enabled")
			return
		case err != nil && inconclusive(err):
			rep.add("suite", gWarn, "AES-128/ChaCha20 probe inconclusive: %s", shortErr(err))
			return
		}
		rep.add("suite", gPass, "only TLS_AES_256_GCM_SHA384 accepted")
		return
	}

	// TLS 1.2: Go can restrict suites natively.
	p := s.handshake(ctx, t, hello{minV: tls.VersionTLS12, maxV: tls.VersionTLS12, cipherSuites: tls12AES256})
	if !p.ok() {
		if inconclusive(p.err) {
			rep.add("suite", gWarn, "AES-256 probe inconclusive: %s", shortErr(p.err))
		} else {
			rep.add("suite", gFail, "no ECDHE AES-256-GCM-SHA384 suite accepted")
		}
		return
	}
	var others []uint16
	for _, cs := range tls.CipherSuites() {
		if cs.ID == tls12AES256[0] || cs.ID == tls12AES256[1] {
			continue
		}
		for _, v := range cs.SupportedVersions {
			if v == tls.VersionTLS12 {
				others = append(others, cs.ID)
				break
			}
		}
	}
	if o := s.handshake(ctx, t, hello{minV: tls.VersionTLS12, maxV: tls.VersionTLS12, cipherSuites: others}); o.ok() {
		rep.add("suite", gWarn, "%s accepted, but %s also enabled", tls.CipherSuiteName(p.state.CipherSuite), tls.CipherSuiteName(o.state.CipherSuite))
		return
	}
	rep.add("suite", gPass, "only %s accepted", tls.CipherSuiteName(p.state.CipherSuite))
}

// gradeKey applies the profile's key requirements to one certificate's key.
func gradeKey(pub any, p profile) (grade, string) {
	// classical returns g for CNSA 1.0 and, because CNSA 2.0 requires ML-DSA-87
	// for all certificates, at best a warning under CNSA 2.0.
	classical := func(g grade, note string) (grade, string) {
		if p == cnsa2 && g == gPass {
			return gWarn, note + " (classical; CNSA 2.0 requires ML-DSA-87)"
		}
		return g, note
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		switch bits := k.N.BitLen(); {
		case bits >= 3072:
			return classical(gPass, fmt.Sprintf("RSA-%d", bits))
		case bits >= 2048 && p == cnsa1:
			return gWarn, fmt.Sprintf("RSA-%d (2048 is legacy-support only; need 3072)", bits)
		default:
			return gFail, fmt.Sprintf("RSA-%d too small", bits)
		}
	case *ecdsa.PublicKey:
		switch name := k.Curve.Params().Name; {
		case name == "P-384":
			return classical(gPass, "ECDSA P-384")
		case name == "P-521" && p == cnsa1:
			return gWarn, "ECDSA P-521 (CNSA 1.0 Table II specifies P-384)"
		case name == "P-521":
			return classical(gPass, "ECDSA P-521")
		default:
			return gFail, "ECDSA " + name + " (only P-384 approved)"
		}
	case ed25519.PublicKey:
		return gFail, "Ed25519 (EdDSA not approved)"
	case *dsa.PublicKey:
		return gFail, "DSA (not approved)"
	case *mldsa.PublicKey:
		switch {
		case k.Parameters() != mldsa.MLDSA87():
			return gFail, "ML-DSA " + k.Parameters().String() + " (only ML-DSA-87 approved)"
		case p == cnsa1:
			return gWarn, "ML-DSA-87 (post-quantum; outside CNSA 1.0)"
		default:
			return gPass, "ML-DSA-87"
		}
	}
	return gFail, fmt.Sprintf("unrecognized key type %T", pub)
}

// gradeSig applies the hash requirement: SHA-384 for CNSA 1.0 (Table II);
// SHA-384 or SHA-512 for CNSA 2.0 (Table I).
func gradeSig(alg x509.SignatureAlgorithm, p profile) (grade, string) {
	switch alg {
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		return gPass, alg.String()
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		if p == cnsa1 {
			return gWarn, alg.String() + " (CNSA 1.0 specifies SHA-384)"
		}
		return gPass, alg.String()
	case x509.MLDSA87:
		if p == cnsa1 {
			return gWarn, "ML-DSA-87 (post-quantum; outside CNSA 1.0)"
		}
		return gPass, alg.String()
	}
	return gFail, alg.String() + " (need SHA-384" + map[profile]string{cnsa1: ")", cnsa2: "/512 or ML-DSA-87)"}[p]
}

// cnsaCert grades the verified chain (or the presented chain when it does not
// verify). The self-signature of a self-signed root is not graded.
func cnsaCert(r *result, rep *cnsaReport) {
	if r.certUnread != nil {
		rep.add("cert", gWarn, certNotChecked)
		return
	}
	chain := r.verifiedChain
	if chain == nil {
		chain = r.certChain
	}
	if len(chain) == 0 {
		rep.add("cert", gFail, "no certificate presented")
		return
	}
	worst, note := gPass, ""
	leafDesc := ""
	for i, c := range chain {
		// Go cannot check a self-signature it does not know (composite ML-DSA,
		// SLH-DSA); fall back to issuer == subject for those.
		selfSigned := i == len(chain)-1 && (c.CheckSignatureFrom(c) == nil ||
			c.SignatureAlgorithm == x509.UnknownSignatureAlgorithm && bytes.Equal(c.RawIssuer, c.RawSubject))
		role := "intermediate"
		switch {
		case i == 0:
			role = "leaf"
		case selfSigned:
			role = "root"
		}
		kg, kn := gradeCertKey(c, rep.profile)
		if i == 0 {
			leafDesc = kn
		}
		if kg > worst {
			worst, note = kg, role+" key: "+kn
		}
		if selfSigned {
			continue // self-signed root
		}
		if sg, sn := gradeCertSig(c, rep.profile); sg > worst {
			worst, note = sg, role+" signature: "+sn
		}
	}
	if worst == gPass {
		rep.add("cert", gPass, "chain of %d: leaf %s, approved signatures", len(chain), leafDesc)
		return
	}
	rep.add("cert", worst, "%s", note)
}
