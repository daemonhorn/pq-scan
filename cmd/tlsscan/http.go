package main

// --http: test specific HTTP versions. HTTP/1.1 and HTTP/2 are TLS over TCP,
// told apart by ALPN; HTTP/3 is TLS inside QUIC over UDP. No HTTP request is
// sent: a version counts as offered when the TLS handshake agrees to it.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"iter"
	"net"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/quic"
)

var (
	// errNoQUIC wraps a QUIC attempt that ran out of time.
	errNoQUIC = errors.New("no QUIC response (UDP timeout)")
	// errQUICClosed: the server dropped the connection for a reason other
	// than a TLS alert, so it did not answer what was offered.
	errQUICClosed = errors.New("QUIC connection closed by server")
	// errQUICLegacy: QUIC carries TLS 1.3 only (RFC 9001 §4.2).
	errQUICLegacy = errors.New("QUIC does not carry TLS versions before 1.3")
)

// parseHTTPVersions parses --http. "" means the flag was not used.
func parseHTTPVersions(s string) ([]string, error) {
	if s == "" {
		return nil, nil
	}
	var out []string
	for _, v := range strings.Split(s, ",") {
		switch v = strings.TrimSpace(v); v {
		case "1", "1.1":
			v = "1.1"
		case "2", "3":
		default:
			return nil, fmt.Errorf("--http: %q is not 1, 2 or 3", v)
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out, nil
}

// applyHTTP returns one target per requested HTTP version, or t untouched.
func applyHTTP(t target, versions []string) []target {
	if len(versions) == 0 {
		return []target{t}
	}
	out := make([]target, len(versions))
	for i, v := range versions {
		out[i] = t
		out[i].proto = v
	}
	return out
}

// withHTTP applies applyHTTP to each target of seq as it is produced.
func withHTTP(seq iter.Seq[target], versions []string) iter.Seq[target] {
	return func(yield func(target) bool) {
		for t := range seq {
			for _, u := range applyHTTP(t, versions) {
				if !yield(u) {
					return
				}
			}
		}
	}
}

// alpnID is the ALPN protocol name of an HTTP version.
func alpnID(proto string) string {
	switch proto {
	case "2":
		return "h2"
	case "3":
		return "h3"
	}
	return "http/1.1"
}

// requireHTTP turns the outcome of a handshake for a specific HTTP version
// into "not offered" when the server did not agree to it. A server that
// ignores ALPN speaks HTTP/1.1 (RFC 9113 §3.2), so only HTTP/2 and 3 need an
// explicit selection.
func requireHTTP(proto, negotiated string, err error) error {
	if proto == "" {
		return err
	}
	// Alert 120, no_application_protocol: Go's text over TCP, a CRYPTO_ERROR in QUIC.
	refused := err != nil && (strings.Contains(err.Error(), "no application protocol") ||
		strings.Contains(err.Error(), "CRYPTO_ERROR(120)"))
	if refused || (err == nil && proto != "1.1" && negotiated != alpnID(proto)) {
		return fmt.Errorf("HTTP/%s not offered (ALPN)", proto)
	}
	return err
}

// dialTLS completes one handshake with t over its transport and closes the
// connection. It returns the TLS state and the IP address connected to.
func dialTLS(ctx context.Context, t target, cfg *tls.Config) (tls.ConnectionState, string, error) {
	if t.proto == "3" {
		return dialQUIC(ctx, t, cfg)
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{}, Config: cfg}
	conn, err := d.DialContext(ctx, t.dialNetwork(), t.addr())
	if err != nil {
		return tls.ConnectionState{}, "", err
	}
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState(), remoteIP(conn), nil
}

func dialQUIC(ctx context.Context, t target, cfg *tls.Config) (st tls.ConnectionState, ip string, err error) {
	addr, network, err := resolveUDP(ctx, t)
	if err != nil {
		return st, "", err
	}
	cfg = cfg.Clone()
	cfg.NextProtos = []string{"h3"}
	cfg.MinVersion = tls.VersionTLS13
	e, err := quic.Listen(network, ":0", nil)
	if err != nil {
		return st, "", err
	}
	// Close with a cancelled context: do not wait for the peer to drain.
	closed, cancel := context.WithCancel(context.Background())
	cancel()
	defer e.Close(closed)
	// ctx alone limits the handshake.
	conn, err := e.Dial(ctx, network, addr.String(), &quic.Config{TLSConfig: cfg, HandshakeTimeout: -1, MaxIdleTimeout: -1})
	if err != nil {
		return st, "", classifyQUICError(err)
	}
	return conn.ConnectionState(), addr.Addr().String(), nil
}

// classifyQUICError marks QUIC failures that are not a refusal of the TLS
// offer. x/net/quic does not export its error types, hence the text match; a
// CRYPTO_ERROR carries a TLS alert.
func classifyQUICError(err error) error {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%w: %w", errNoQUIC, err)
	case strings.HasPrefix(err.Error(), "peer closed connection:") && !strings.Contains(err.Error(), "CRYPTO_ERROR"):
		return fmt.Errorf("%w: %s", errQUICClosed, strings.TrimPrefix(err.Error(), "peer closed connection: "))
	}
	return err
}

// resolveUDP picks the one address a QUIC probe is sent to, honouring -4/-6.
// Like net.ResolveUDPAddr it prefers IPv4; unlike it, it obeys ctx.
func resolveUDP(ctx context.Context, t target) (netip.AddrPort, string, error) {
	var none netip.AddrPort
	network := t.dialNetwork() // udp, udp4 or udp6
	port, err := net.DefaultResolver.LookupPort(ctx, "udp", t.port)
	if err != nil {
		return none, "", err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", t.host)
	if err != nil {
		return none, "", err
	}
	var pick netip.Addr
	for _, a := range ips {
		a = a.Unmap()
		if (network == "udp4" && !a.Is4()) || (network == "udp6" && !a.Is6()) {
			continue
		}
		if !pick.IsValid() || (a.Is4() && !pick.Is4()) {
			pick = a
		}
	}
	if !pick.IsValid() {
		return none, "", &net.AddrError{Err: "no suitable address found", Addr: t.host}
	}
	family := "udp4"
	if pick.Is6() {
		family = "udp6"
	}
	return netip.AddrPortFrom(pick, uint16(port)), family, nil
}
