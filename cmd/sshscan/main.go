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
	"sync"
	"time"
)

func main() {
	var (
		hostsFile = flag.String("f", "ssh-hosts", "file with hosts to scan, one per line (host[:port], default port 22)")
		ipList    = flag.String("ip", "", "comma-separated IPv4/IPv6 addresses and CIDR prefixes to scan on port 22, instead of -f")
		conc      = flag.Int("c", 50, "number of concurrent scans")
		timeout   = flag.Duration("t", 10*time.Second, "timeout per connection")
		only4     = flag.Bool("4", false, "force IPv4 for all connections")
		only6     = flag.Bool("6", false, "force IPv6 for all connections")
		dual      = flag.Bool("dual-stack", false, "scan every host over both IPv4 and IPv6 (one line per family)")
		verbose   = flag.Bool("verbose", false, "print detailed multi-line output per host")
		jsonOut   = flag.Bool("json", false, "emit one JSON object per host (JSON Lines), always fully detailed")
		cnsa1     = flag.Bool("cnsa-v1", false, "grade each server against NSA CNSA 1.0 (PP-26-4956)")
		cnsa2     = flag.Bool("cnsa-v2", false, "grade each server against NSA CNSA 2.0 (PP-26-4956)")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: %s [-4|-6|--dual-stack] [--verbose] [--json] [--cnsa-v1] [--cnsa-v2] [-f ssh-hosts | -ip addr,cidr,...] [-c N] [-t 10s]\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	mode, err := pickIPMode(*only4, *only6, *dual)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	targets, err := loadTargets(*hostsFile, *ipList, "22")
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	targets = applyIPMode(targets, mode)
	*conc = max(*conc, 1)

	s := &scanner{timeout: *timeout, cnsa1: *cnsa1, cnsa2: *cnsa2}
	ctx := context.Background()

	// Scan concurrently but print in input order as results become ready.
	slots := make([]chan result, len(targets))
	for i := range slots {
		slots[i] = make(chan result, 1)
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < *conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				slots[i] <- s.scan(ctx, targets[i])
			}
		}()
	}
	go func() {
		for i := range targets {
			jobs <- i
		}
		close(jobs)
	}()

	enc := json.NewEncoder(os.Stdout)
	for _, ch := range slots {
		r := <-ch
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
	}
	wg.Wait()
}
