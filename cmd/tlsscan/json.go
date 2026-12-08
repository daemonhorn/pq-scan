package main

import (
	"crypto/x509"
	"time"
)

// jsonResult is the --json record: one per host, always fully detailed
// (independent of --verbose). Fields that do not apply are omitted.
type jsonResult struct {
	Host        string    `json:"host"`
	Port        string    `json:"port"`
	Address     string    `json:"address,omitempty"`      // IP the scan connected to
	IPVersion   int       `json:"ip_version,omitempty"`   // 4 or 6
	HTTPVersion string    `json:"http_version,omitempty"` // with --http: "1.1", "2" or "3"
	Error       string    `json:"error,omitempty"`
	TLSVersion  string    `json:"tls_version,omitempty"`
	CipherSuite string    `json:"cipher_suite,omitempty"`
	ALPN        string    `json:"alpn,omitempty"`
	PQ          *jsonPQ   `json:"pq,omitempty"`
	Cert        *jsonCert `json:"cert,omitempty"`
	// Go could not complete a handshake; the results come from tlsscan's own
	// probes and handshake. cert_warning: the certificate was not read.
	HandshakeIncomplete bool      `json:"handshake_incomplete,omitempty"`
	CertWarning         string    `json:"cert_warning,omitempty"`
	ECH                 *jsonECH  `json:"ech,omitempty"`
	CNSA1               *jsonCNSA `json:"cnsa_v1,omitempty"`
	CNSA2               *jsonCNSA `json:"cnsa_v2,omitempty"`
}

type jsonPQ struct {
	Supported bool   `json:"supported"`
	Group     string `json:"group,omitempty"` // group the server selected
	// HelloRetryOnly: the group was learned from a HelloRetryRequest because
	// Go cannot complete a handshake with it (e.g. MLKEM768, MLKEM1024X448).
	HelloRetryOnly bool `json:"hello_retry_only,omitempty"`
}

type jsonCert struct {
	Valid        bool      `json:"valid"`
	Error        string    `json:"error,omitempty"`
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	KeyAlgorithm string    `json:"key_algorithm"`
	SignatureAlg string    `json:"signature_algorithm"`
	SANCount     int       `json:"san_count"`
	ChainSent    int       `json:"chain_sent"`
	ChainLength  int       `json:"verified_chain_length,omitempty"`
}

type jsonCNSA struct {
	Overall string      `json:"overall"` // PASS, WARN or FAIL
	Checks  []jsonCheck `json:"checks"`
}

type jsonCheck struct {
	Name  string `json:"name"`
	Grade string `json:"grade"`
	Note  string `json:"note"`
}

func (r result) toJSON() jsonResult {
	j := jsonResult{Host: r.t.host, Port: r.t.port, Address: r.addr, IPVersion: ipVersion(r.addr), HTTPVersion: r.t.proto}
	if j.IPVersion == 0 { // no connection: report the forced family, if any
		switch r.t.network {
		case "tcp4":
			j.IPVersion = 4
		case "tcp6":
			j.IPVersion = 6
		}
	}
	if r.err != nil {
		j.Error = familyErr(r.t, shortErr(r.err))
		return j
	}
	j.TLSVersion = versionName(r.version)
	j.CipherSuite = r.cipher
	j.ALPN = r.alpn
	j.PQ = &jsonPQ{Supported: r.pq}
	if r.pq {
		j.PQ.Group = groupName(r.pqGroup)
		j.PQ.HelloRetryOnly = r.pqHRR
	}
	if len(r.certChain) > 0 {
		j.Cert = certJSON(r.certChain[0], r)
	}
	j.HandshakeIncomplete = r.goErr != nil
	if r.certUnread != nil {
		j.CertWarning = certNotChecked
	}
	if r.ech != nil {
		j.ECH = r.ech.toJSON()
	}
	j.CNSA1, j.CNSA2 = cnsaJSON(r.cnsa1), cnsaJSON(r.cnsa2)
	return j
}

func certJSON(leaf *x509.Certificate, r result) *jsonCert {
	c := &jsonCert{
		Valid:        r.certErr == nil,
		Subject:      leaf.Subject.String(),
		Issuer:       leaf.Issuer.String(),
		NotBefore:    leaf.NotBefore.UTC(),
		NotAfter:     leaf.NotAfter.UTC(),
		KeyAlgorithm: leaf.PublicKeyAlgorithm.String(),
		SignatureAlg: leaf.SignatureAlgorithm.String(),
		SANCount:     len(leaf.DNSNames) + len(leaf.IPAddresses),
		ChainSent:    len(r.certChain),
		ChainLength:  len(r.verifiedChain),
	}
	if r.certErr != nil {
		c.Error = shortErr(r.certErr)
	}
	return c
}

func cnsaJSON(rep *cnsaReport) *jsonCNSA {
	if rep == nil {
		return nil
	}
	c := &jsonCNSA{Overall: rep.overall().String(), Checks: []jsonCheck{}}
	for _, k := range rep.checks {
		c.Checks = append(c.Checks, jsonCheck{k.name, k.g.String(), k.note})
	}
	return c
}

// jsonECH: advertised = an ech parameter exists in DNS; enabled = the server
// accepted a handshake using it. status is no|enabled|rejected|failed|unknown.
type jsonECH struct {
	Status       string          `json:"status"`
	Advertised   bool            `json:"advertised"`
	Enabled      bool            `json:"enabled"`
	PublicName   string          `json:"public_name,omitempty"`
	Configs      []jsonECHConfig `json:"configs,omitempty"`
	RetryOffered bool            `json:"retry_configs_offered,omitempty"`
	Error        string          `json:"error,omitempty"`
}

type jsonECHConfig struct {
	ID         uint8  `json:"config_id"`
	KEM        string `json:"kem"`
	PublicName string `json:"public_name"`
	Suites     int    `json:"cipher_suites"`
}

func (e *echInfo) toJSON() *jsonECH {
	j := &jsonECH{
		Status:       e.status.String(),
		Advertised:   e.status != echNone && e.status != echUnknown,
		Enabled:      e.status == echEnabled,
		PublicName:   e.publicName(),
		RetryOffered: e.retryOffered,
	}
	for _, c := range e.configs {
		j.Configs = append(j.Configs, jsonECHConfig{c.ID, kemName(c.KEM), c.PublicName, c.Suites})
	}
	if e.err != nil {
		j.Error = shortErr(e.err)
	}
	return j
}
