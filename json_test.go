package main

import (
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

func TestJSONRecord(t *testing.T) {
	p := newPKICurve(t, elliptic.P384(), time.Now().Add(24*time.Hour))
	tgt := serve(t, &tls.Config{Certificates: []tls.Certificate{p.leaf}, CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}})
	s := &scanner{timeout: 5 * time.Second, roots: p.pool, cnsa2: true}
	r := s.scan(context.Background(), tgt)

	b, err := json.Marshal(r.toJSON())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "\n") {
		t.Fatal("record must be a single line")
	}
	var got jsonResult
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Host != "localhost" || got.TLSVersion != "TLS1.3" {
		t.Errorf("host/version wrong: %+v", got)
	}
	if got.PQ == nil || !got.PQ.Supported || got.PQ.Group != "SecP384r1MLKEM1024" {
		t.Errorf("pq wrong: %+v", got.PQ)
	}
	if got.Cert == nil || !got.Cert.Valid || got.Cert.KeyAlgorithm != "ECDSA" {
		t.Errorf("cert wrong: %+v", got.Cert)
	}
	if got.CNSA2 == nil || got.CNSA2.Overall != "WARN" || len(got.CNSA2.Checks) != 5 {
		t.Errorf("cnsa_v2 wrong: %+v", got.CNSA2)
	}
	if got.CNSA1 != nil {
		t.Errorf("cnsa_v1 should be absent when only v2 requested: %+v", got.CNSA1)
	}
}

func TestJSONErrorAndNoCNSA(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	_, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	s := &scanner{timeout: 2 * time.Second}
	b, _ := json.Marshal(s.scan(context.Background(), target{host: "127.0.0.1", port: port}).toJSON())
	var m map[string]any
	json.Unmarshal(b, &m)
	if m["error"] == nil || m["pq"] != nil || m["cert"] != nil || m["cnsa_v1"] != nil || m["cnsa_v2"] != nil {
		t.Errorf("error record should hold only host/port/error: %s", b)
	}
}
