package main

// jsonResult is the --json record: one per host (JSON Lines), always fully
// detailed regardless of --verbose. Inapplicable fields are omitted.
type jsonResult struct {
	Host      string    `json:"host"`
	Port      string    `json:"port"`
	Address   string    `json:"address,omitempty"`
	IPVersion int       `json:"ip_version,omitempty"`
	Error     string    `json:"error,omitempty"`
	Banner    string    `json:"banner,omitempty"`
	Software  string    `json:"software,omitempty"`
	PQ        *jsonPQ   `json:"pq,omitempty"`
	Algs      *jsonAlgs `json:"algorithms,omitempty"`
	RSABits   int       `json:"rsa_host_key_bits,omitempty"`
	CNSA1     *jsonCNSA `json:"cnsa_v1,omitempty"`
	CNSA2     *jsonCNSA `json:"cnsa_v2,omitempty"`
}

type jsonPQ struct {
	Supported  bool     `json:"supported"` // server advertises at least one PQ key exchange
	Algorithms []string `json:"algorithms,omitempty"`
	Preferred  bool     `json:"preferred"` // the server's first-choice key exchange is PQ
}

type jsonAlgs struct {
	Kex         []string `json:"kex"`
	HostKey     []string `json:"host_key"`
	Ciphers     []string `json:"ciphers"`
	MACs        []string `json:"macs"`
	Compression []string `json:"compression"`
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
	j := jsonResult{Host: r.t.host, Port: r.t.port}
	switch r.t.network {
	case "tcp4":
		j.IPVersion = 4
	case "tcp6":
		j.IPVersion = 6
	}
	if r.err != nil {
		j.Error = familyErr(r.t, shortErr(r.err))
		return j
	}
	p := r.probe
	j.Address, j.IPVersion = p.addr, ipVersion(p.addr)
	j.Banner, j.Software = p.banner, software(p.banner)
	j.PQ = &jsonPQ{Supported: len(r.pq) > 0, Algorithms: r.pq, Preferred: r.pqPref}
	j.Algs = &jsonAlgs{
		Kex: cleanKex(p.init.Kex), HostKey: p.init.HostKey,
		Ciphers:     union(p.init.EncC2S, p.init.EncS2C),
		MACs:        union(p.init.MacC2S, p.init.MacS2C),
		Compression: union(p.init.CompC2S, p.init.CompS2C),
	}
	j.RSABits = p.rsaBits
	j.CNSA1, j.CNSA2 = cnsaJSON(r.cnsa1), cnsaJSON(r.cnsa2)
	return j
}

func cnsaJSON(rep *report) *jsonCNSA {
	if rep == nil {
		return nil
	}
	c := &jsonCNSA{Overall: rep.overall().String(), Checks: []jsonCheck{}}
	for _, k := range rep.checks {
		c.Checks = append(c.Checks, jsonCheck{k.name, k.g.String(), k.note})
	}
	return c
}
