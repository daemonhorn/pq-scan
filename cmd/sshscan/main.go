// sshscan reads a list of SSH servers and reports, for each one, whether it
// supports post-quantum key exchange and how its advertised algorithms grade
// against NSA CNSA 1.0 / 2.0 (see README).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"
)

func main() {
	var (
		hostsFile  = flag.String("f", "ssh-hosts", "file with hosts to scan, one per line (host, or \"host --port N\")")
		targetList = flag.String("target", "", "comma-separated hostnames, IPv4/IPv6 addresses and CIDR prefixes to scan, instead of -f")
		port       = flag.Int("port", 22, "port to scan; a hosts-file line may set its own with \"host --port N\"")
		conc       = flag.Int("c", 50, "number of concurrent scans")
		timeout    = flag.Duration("t", 10*time.Second, "timeout per connection")
		only4      = flag.Bool("4", false, "force IPv4 for all connections")
		only6      = flag.Bool("6", false, "force IPv6 for all connections")
		dual       = flag.Bool("dual-stack", false, "scan every host over both IPv4 and IPv6 (one line per family)")
		verbose    = flag.Bool("verbose", false, "print detailed multi-line output per host")
		jsonOut    = flag.Bool("json", false, "emit one JSON object per host (JSON Lines), always fully detailed")
		cnsa1      = flag.Bool("cnsa-v1", false, "grade each server against NSA CNSA 1.0 (PP-26-4956)")
		cnsa2      = flag.Bool("cnsa-v2", false, "grade each server against NSA CNSA 2.0 (PP-26-4956)")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: %s [-4|-6|--dual-stack] [--verbose] [--json] [--cnsa-v1] [--cnsa-v2] [-f ssh-hosts | -target host,addr,cidr,...] [--port 22] [-c N] [-t 10s]\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	mode, err := pickIPMode(*only4, *only6, *dual)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	defaultPort, err := portString(*port)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	targets, err := loadTargets(*hostsFile, *targetList, defaultPort)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	targets = withIPMode(targets, mode)
	*conc = max(*conc, 1)

	s := &scanner{timeout: *timeout, cnsa1: *cnsa1, cnsa2: *cnsa2}
	ctx := context.Background()

	enc := json.NewEncoder(os.Stdout)
	// Scan concurrently but print in input order as results become ready.
	scanOrdered(targets, *conc, func(t target) result { return s.scan(ctx, t) }, func(r result) {
		switch {
		case *jsonOut:
			if err := enc.Encode(r.toJSON()); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
		case *verbose:
			fmt.Print(r.verbose())
		default:
			fmt.Println(r.summary())
		}
	})
}
