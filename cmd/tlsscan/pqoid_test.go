package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"
)

// certWithOIDs returns a parsed certificate whose public key and outer
// signature algorithm are replaced by keyOID and sigOID (nil keeps the
// original). The signature is not valid; only parsing and grading are tested.
func certWithOIDs(t *testing.T, keyOID, sigOID asn1.ObjectIdentifier) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pq"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	var outer []asn1.RawValue // tbsCertificate, signatureAlgorithm, signature
	if _, err := asn1.Unmarshal(der, &outer); err != nil || len(outer) != 3 {
		t.Fatalf("certificate: %v", err)
	}
	var tbs []asn1.RawValue
	if _, err := asn1.Unmarshal(outer[0].FullBytes, &tbs); err != nil {
		t.Fatal(err)
	}
	marshal := func(v any) asn1.RawValue {
		b, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return asn1.RawValue{FullBytes: b}
	}
	alg := func(oid asn1.ObjectIdentifier) asn1.RawValue {
		return marshal(struct{ Algorithm asn1.ObjectIdentifier }{oid})
	}
	// tbs: [0]version serial signature issuer validity subject spki ...
	if keyOID != nil {
		tbs[6] = marshal(struct {
			Algorithm struct{ Algorithm asn1.ObjectIdentifier }
			PublicKey asn1.BitString
		}{struct{ Algorithm asn1.ObjectIdentifier }{keyOID}, asn1.BitString{Bytes: make([]byte, 32), BitLength: 256}})
	}
	if sigOID != nil {
		tbs[2], outer[1] = alg(sigOID), alg(sigOID)
	}
	outer[0] = marshal(tbs)
	c, err := x509.ParseCertificate(marshal(outer).FullBytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return c
}

func TestPQOIDGrading(t *testing.T) {
	composite := func(n int) asn1.ObjectIdentifier {
		return append(append(asn1.ObjectIdentifier{}, oidCompositeArc...), n)
	}
	slh := func(n int) asn1.ObjectIdentifier { return append(append(asn1.ObjectIdentifier{}, oidSigAlgsArc...), n) }
	for _, tc := range []struct {
		oid    asn1.ObjectIdentifier
		name   string
		v1, v2 grade
	}{
		{composite(49), "MLDSA87-ECDSA-P384-SHA512", gWarn, gWarn},
		{composite(54), "MLDSA87-ECDSA-P521-SHA512", gWarn, gWarn},
		{composite(46), "MLDSA65-ECDSA-P384-SHA512", gFail, gFail},
		{composite(39), "MLDSA44-Ed25519-SHA512", gFail, gFail},
		{slh(24), "SLH-DSA-SHA2-256s", gFail, gFail},
		{slh(46), "HashSLH-DSA-SHAKE-256f-SHAKE256", gFail, gFail},
	} {
		c := certWithOIDs(t, tc.oid, tc.oid)
		if c.PublicKey != nil || c.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
			t.Fatalf("%v: Go parsed the key or signature; the OID fallback is not exercised", tc.oid)
		}
		for _, p := range []struct {
			prof profile
			want grade
		}{{cnsa1, tc.v1}, {cnsa2, tc.v2}} {
			kg, kn := gradeCertKey(c, p.prof)
			sg, sn := gradeCertSig(c, p.prof)
			if kg != p.want || sg != p.want || !strings.Contains(kn, tc.name) || !strings.Contains(sn, tc.name) {
				t.Errorf("%s profile %d: key %s %q, sig %s %q; want %s", tc.name, p.prof, kg, kn, sg, sn, p.want)
			}
		}
	}

	// OIDs outside the tables, or unused arcs, stay unrecognized.
	for _, oid := range []asn1.ObjectIdentifier{composite(36), composite(55), slh(32), slh(47), {1, 2, 3, 4}} {
		if a, ok := lookupPQOID(oid); ok {
			t.Errorf("lookupPQOID(%v) = %+v, want none", oid, a)
		}
	}
	c := certWithOIDs(t, asn1.ObjectIdentifier{1, 2, 3, 4}, nil)
	if g, n := gradeCertKey(c, cnsa2); g != gFail || !strings.Contains(n, "1.2.3.4") {
		t.Errorf("unknown key OID: %s %q", g, n)
	}

	// A normal certificate still goes through crypto/x509's own types.
	c = certWithOIDs(t, nil, nil)
	if g, n := gradeCertKey(c, cnsa1); g != gPass || n != "ECDSA P-384" {
		t.Errorf("P-384 cert: %s %q", g, n)
	}
}
