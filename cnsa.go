package main

// --cnsa grades each host against the externally observable criteria in
// NSA "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956, Dec 2026):
//
//	ver    §2   TLS 1.3 (TLS 1.2 only with CNSA 1.0 algorithms); no TLS 1.0/1.1
//	kex    §2   ML-KEM-1024 key exchange (CNSA 2.0), else P-384/P-521 (CNSA 1.0)
//	groups §2/§5 weaker groups (X25519, P-256, ML-KEM-768 hybrids) removed
//	suite  App. AES-256 / SHA-384 cipher suite
//	cert   §3/§4 leaf and chain: RSA >= 3072 (2048 legacy) or P-384/P-521,
//	             SHA-384/512 signatures, ML-DSA-87; no DSA/EdDSA
//
// Everything else in the advisory (inventory, IPsec/SSH, code signing, vendor
// engagement, mitigation plans, live traffic detection) is organizational or
// not observable from a remote TLS handshake and is out of scope.

import (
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

type cnsaReport struct{ checks []check }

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
		(errors.As(err, &ne) && ne.Timeout()) ||
		(errors.As(err, &oe) && oe.Op == "dial")
}

func (s *scanner) gradeCNSA(ctx context.Context, t target, r *result) *cnsaReport {
	rep := &cnsaReport{}
	s.cnsaVersion(ctx, t, r, rep)
	s.cnsaKex(ctx, t, r, rep)
	s.cnsaGroups(ctx, t, rep)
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
	case r.version == tls.VersionTLS12:
		rep.add("ver", gWarn, "TLS1.2 negotiated; acceptable only with CNSA 1.0 algorithms, TLS 1.3 preferred")
	default:
		rep.add("ver", gFail, "%s negotiated", versionName(r.version))
	}
}

func (s *scanner) cnsaKex(ctx context.Context, t target, r *result, rep *cnsaReport) {
	if p := s.handshake(ctx, t, hello{groups: cnsa2Groups}); p.ok() {
		rep.add("kex", gPass, "ML-KEM-1024 key exchange accepted (%s)", groupName(p.state.CurveID))
		return
	} else if inconclusive(p.err) {
		rep.add("kex", gWarn, "ML-KEM-1024 probe inconclusive: %s", shortErr(p.err))
		return
	}
	if p := s.handshake(ctx, t, hello{groups: cnsa1Groups}); p.ok() {
		rep.add("kex", gWarn, "no ML-KEM-1024; classical %s only (CNSA 1.0 interim)", groupName(p.state.CurveID))
		return
	}
	if r.pq {
		rep.add("kex", gFail, "PQ via %s only (ML-KEM-768); CNSA 2.0 requires ML-KEM-1024", groupName(r.pqGroup))
		return
	}
	rep.add("kex", gFail, "neither ML-KEM-1024 nor P-384/P-521 accepted")
}

func (s *scanner) cnsaGroups(ctx context.Context, t target, rep *cnsaReport) {
	p := s.handshake(ctx, t, hello{groups: nonApprovedGroups})
	switch {
	case p.ok():
		rep.add("groups", gFail, "accepts non-approved group %s; remove it", groupName(p.state.CurveID))
	case inconclusive(p.err):
		rep.add("groups", gWarn, "weak-group probe inconclusive: %s", shortErr(p.err))
	default:
		rep.add("groups", gPass, "X25519, P-256 and ML-KEM-768 hybrids rejected (FFDHE not probed)")
	}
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
		if err == nil && others {
			rep.add("suite", gWarn, "TLS_AES_256_GCM_SHA384 accepted, but AES-128/ChaCha20 also enabled")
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

// gradeKey applies the Appendix key requirements to one certificate's key.
func gradeKey(pub any) (grade, string) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		switch bits := k.N.BitLen(); {
		case bits >= 3072:
			return gPass, fmt.Sprintf("RSA-%d", bits)
		case bits >= 2048:
			return gWarn, fmt.Sprintf("RSA-%d (2048 is legacy-support only; need 3072)", bits)
		default:
			return gFail, fmt.Sprintf("RSA-%d too small", bits)
		}
	case *ecdsa.PublicKey:
		name := k.Curve.Params().Name
		if name == "P-384" || name == "P-521" {
			return gPass, "ECDSA " + name
		}
		return gFail, "ECDSA " + name + " (only P-384/P-521 approved)"
	case ed25519.PublicKey:
		return gFail, "Ed25519 (EdDSA not approved)"
	case *dsa.PublicKey:
		return gFail, "DSA (not approved)"
	case *mldsa.PublicKey:
		if k.Parameters() == mldsa.MLDSA87() {
			return gPass, "ML-DSA-87"
		}
		return gFail, "ML-DSA " + k.Parameters().String() + " (only ML-DSA-87 approved)"
	}
	return gFail, fmt.Sprintf("unrecognized key type %T", pub)
}

// gradeSig applies the hash requirement (SHA-384 or SHA-512) to a signature.
func gradeSig(alg x509.SignatureAlgorithm) (grade, string) {
	switch alg {
	case x509.SHA384WithRSA, x509.SHA512WithRSA, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
		x509.ECDSAWithSHA384, x509.ECDSAWithSHA512, x509.MLDSA87:
		return gPass, alg.String()
	}
	return gFail, alg.String() + " (need SHA-384/512 or ML-DSA-87)"
}

// cnsaCert grades the verified chain (or the presented chain when it does not
// verify). The self-signature of a self-signed root is not graded.
func cnsaCert(r *result, rep *cnsaReport) {
	chain := r.verifiedChain
	if chain == nil {
		chain = r.certChain
	}
	if len(chain) == 0 {
		rep.add("cert", gFail, "no certificate presented")
		return
	}
	worst, note := gPass, ""
	var desc []string
	for i, c := range chain {
		role := "intermediate"
		switch {
		case i == 0:
			role = "leaf"
		case i == len(chain)-1:
			role = "root"
		}
		kg, kn := gradeKey(c.PublicKey)
		if i == 0 {
			desc = append(desc, kn)
		}
		if kg > worst {
			worst, note = kg, role+" key: "+kn
		}
		selfSigned := i == len(chain)-1 && c.CheckSignatureFrom(c) == nil
		if selfSigned {
			continue
		}
		if sg, sn := gradeSig(c.SignatureAlgorithm); sg > worst {
			worst, note = sg, role+" signature: "+sn
		}
	}
	if worst == gPass {
		rep.add("cert", gPass, "chain of %d: leaf %s, SHA-384/512 signatures", len(chain), desc[0])
		return
	}
	rep.add("cert", worst, "%s", note)
}
