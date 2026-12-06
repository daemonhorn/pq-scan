package main

// Post-quantum certificate algorithms that Go's crypto/x509 does not parse.
// x509.ParseCertificate accepts such certificates but leaves PublicKey nil and
// SignatureAlgorithm unknown, so they are recognised here by OID. A leaf with
// one of these keys cannot complete a Go handshake, so in practice they show up
// as intermediates or roots of a chain whose leaf Go does understand.

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
)

// pqAlg is a composite ML-DSA (RFC 10073) or SLH-DSA (RFC 9909) algorithm.
type pqAlg struct {
	name  string // e.g. "MLDSA87-ECDSA-P384-SHA512"
	mldsa int    // ML-DSA parameter set of a composite: 44, 65 or 87; 0 for SLH-DSA
}

// compositeMLDSA maps the last arc of 1.3.6.1.5.5.7.6.N (RFC 10073 §6).
var compositeMLDSA = map[int]pqAlg{
	37: {"MLDSA44-RSA2048-PSS-SHA256", 44},
	38: {"MLDSA44-RSA2048-PKCS15-SHA256", 44},
	39: {"MLDSA44-Ed25519-SHA512", 44},
	40: {"MLDSA44-ECDSA-P256-SHA256", 44},
	41: {"MLDSA65-RSA3072-PSS-SHA512", 65},
	42: {"MLDSA65-RSA3072-PKCS15-SHA512", 65},
	43: {"MLDSA65-RSA4096-PSS-SHA512", 65},
	44: {"MLDSA65-RSA4096-PKCS15-SHA512", 65},
	45: {"MLDSA65-ECDSA-P256-SHA512", 65},
	46: {"MLDSA65-ECDSA-P384-SHA512", 65},
	47: {"MLDSA65-ECDSA-brainpoolP256r1-SHA512", 65},
	48: {"MLDSA65-Ed25519-SHA512", 65},
	49: {"MLDSA87-ECDSA-P384-SHA512", 87},
	50: {"MLDSA87-ECDSA-brainpoolP384r1-SHA512", 87},
	51: {"MLDSA87-Ed448-SHAKE256", 87},
	52: {"MLDSA87-RSA3072-PSS-SHA512", 87},
	53: {"MLDSA87-RSA4096-PSS-SHA512", 87},
	54: {"MLDSA87-ECDSA-P521-SHA512", 87},
}

// slhDSA maps the last arc of 2.16.840.1.101.3.4.3.N (RFC 9909 §3): 20-31 pure,
// 35-46 HashSLH-DSA.
var slhDSA = map[int]string{
	20: "SLH-DSA-SHA2-128s", 21: "SLH-DSA-SHA2-128f", 22: "SLH-DSA-SHA2-192s",
	23: "SLH-DSA-SHA2-192f", 24: "SLH-DSA-SHA2-256s", 25: "SLH-DSA-SHA2-256f",
	26: "SLH-DSA-SHAKE-128s", 27: "SLH-DSA-SHAKE-128f", 28: "SLH-DSA-SHAKE-192s",
	29: "SLH-DSA-SHAKE-192f", 30: "SLH-DSA-SHAKE-256s", 31: "SLH-DSA-SHAKE-256f",
	35: "HashSLH-DSA-SHA2-128s-SHA256", 36: "HashSLH-DSA-SHA2-128f-SHA256",
	37: "HashSLH-DSA-SHA2-192s-SHA512", 38: "HashSLH-DSA-SHA2-192f-SHA512",
	39: "HashSLH-DSA-SHA2-256s-SHA512", 40: "HashSLH-DSA-SHA2-256f-SHA512",
	41: "HashSLH-DSA-SHAKE-128s-SHAKE128", 42: "HashSLH-DSA-SHAKE-128f-SHAKE128",
	43: "HashSLH-DSA-SHAKE-192s-SHAKE256", 44: "HashSLH-DSA-SHAKE-192f-SHAKE256",
	45: "HashSLH-DSA-SHAKE-256s-SHAKE256", 46: "HashSLH-DSA-SHAKE-256f-SHAKE256",
}

var (
	oidCompositeArc = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6}
	oidSigAlgsArc   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3}
)

func underArc(oid, arc asn1.ObjectIdentifier) (int, bool) {
	if len(oid) != len(arc)+1 || !oid[:len(arc)].Equal(arc) {
		return 0, false
	}
	return oid[len(arc)], true
}

func lookupPQOID(oid asn1.ObjectIdentifier) (pqAlg, bool) {
	if n, ok := underArc(oid, oidCompositeArc); ok {
		a, ok := compositeMLDSA[n]
		return a, ok
	}
	if n, ok := underArc(oid, oidSigAlgsArc); ok {
		if name, ok := slhDSA[n]; ok {
			return pqAlg{name: name}, true
		}
	}
	return pqAlg{}, false
}

// gradePQAlg grades a composite ML-DSA or SLH-DSA key or signature. CNSA 2.0
// names ML-DSA-87 alone, so a composite built on it warns rather than passes;
// SLH-DSA is in neither CNSA suite.
func gradePQAlg(a pqAlg, p profile) (grade, string) {
	switch {
	case a.mldsa == 0:
		return gFail, a.name + " (SLH-DSA is not in CNSA 1.0 or 2.0)"
	case a.mldsa != 87:
		return gFail, fmt.Sprintf("%s (composite ML-DSA-%d; only ML-DSA-87 approved)", a.name, a.mldsa)
	case p == cnsa1:
		return gWarn, a.name + " (post-quantum; outside CNSA 1.0)"
	}
	return gWarn, a.name + " (composite; CNSA 2.0 specifies ML-DSA-87 alone)"
}

// spkiOID returns the public key algorithm OID of c, or nil.
func spkiOID(c *x509.Certificate) asn1.ObjectIdentifier {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err != nil {
		return nil
	}
	return spki.Algorithm.Algorithm
}

// sigOID returns the OID of the algorithm the issuer signed c with, or nil.
func sigOID(c *x509.Certificate) asn1.ObjectIdentifier {
	var cert struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.Raw, &cert); err != nil {
		return nil
	}
	return cert.Algorithm.Algorithm
}

// gradeCertKey grades c's public key, falling back to the OID tables for
// keys crypto/x509 does not parse.
func gradeCertKey(c *x509.Certificate, p profile) (grade, string) {
	if c.PublicKey == nil {
		oid := spkiOID(c)
		if a, ok := lookupPQOID(oid); ok {
			return gradePQAlg(a, p)
		}
		return gFail, fmt.Sprintf("unrecognized key algorithm %v", oid)
	}
	return gradeKey(c.PublicKey, p)
}

// gradeCertSig grades the algorithm c was signed with, falling back to the
// OID tables for signatures crypto/x509 does not know.
func gradeCertSig(c *x509.Certificate, p profile) (grade, string) {
	if c.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		oid := sigOID(c)
		if a, ok := lookupPQOID(oid); ok {
			return gradePQAlg(a, p)
		}
		return gFail, fmt.Sprintf("unrecognized signature algorithm %v", oid)
	}
	return gradeSig(c.SignatureAlgorithm, p)
}
