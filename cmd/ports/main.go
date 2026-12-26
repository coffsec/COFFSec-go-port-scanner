// Command ports is the COFFSec scanner: a TCP, SYN, UDP and ICMP port
// scanner with full response content, usable as a CLI or, with -web, as a
// local management portal. The work lives in internal/; this file is only
// flags and wiring.
package main

import (
	"flag"
	"fmt"
	"os"
	"ports/internal/model"
	"ports/internal/probe"
	"ports/internal/report"
	"ports/internal/scan"
	"ports/internal/target"
	"ports/internal/web"
	"strings"
	"sync/atomic"
	"time"
)

func main() {
	targets := flag.String("target", "", "targets: IP, hostname or CIDR, comma or newline separated")
	list := flag.String("list", "", "file with one target per line")
	ports := flag.String("ports", "1-65535", "22,80,443 or 1-1024")
	proto := flag.String("proto", "tcp", "tcp, syn, udp or icmp")
	workers := flag.Int("workers", 4000, "concurrent probes")
	timeout := flag.Duration("timeout", 300*time.Millisecond, "per-probe timeout")
	all := flag.Bool("all", false, "include closed and filtered")
	pn := flag.Bool("Pn", false, "skip host discovery, treat every target as up")
	format := flag.String("format", "table", "table, csv or json")
	out := flag.String("out", "", "write results here instead of stdout")
	webAddr := flag.String("web", "", "serve the portal on this address, e.g. 127.0.0.1:8080")
	flag.Parse()

	if *webAddr != "" {
		fmt.Fprintf(os.Stderr, "ports: portal on http://%s\n", *webAddr)
		if err := web.Serve(*webAddr); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	spec := *targets
	if args := flag.Args(); len(args) > 0 {
		spec += " " + strings.Join(args, " ")
	}
	if *list != "" {
		b, err := os.ReadFile(*list)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		spec += "\n" + string(b)
	}

	hosts, err := target.ParseTargets(spec)
	if err != nil {
		fmt.Fprintln(os.Stderr, "usage: ports -target 10.0.0.0/24,10.0.1.5 -ports 22,80,443 [-proto syn] [-Pn]")
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	portsList := []int{0}
	if *proto != "icmp" {
		if portsList, err = target.ParsePorts(*ports); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	}

	opts := model.Options{Proto: model.NormProto(*proto), Workers: *workers, Timeout: *timeout, All: *all}

	if opts.Proto == "syn" {
		if err := probe.CheckSYN(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}

	if !*pn {
		fmt.Fprintf(os.Stderr, "ports: %d targets, checking which answer\n", len(hosts))
		hosts = scan.Discover(hosts, opts, nil)
		if len(hosts) == 0 {
			fmt.Fprintln(os.Stderr, "ports: nothing answered; -Pn skips discovery and scans anyway")
			os.Exit(0)
		}
	}

	total := len(hosts) * len(portsList)
	if total > 20000000 {
		fmt.Fprintf(os.Stderr, "ports: %d probes is too many for one run; narrow the ports or the range\n", total)
		os.Exit(2)
	}

	w := os.Stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		defer f.Close()
		w = f
	}

	counts := map[string]int{}
	var done int64
	stop := make(chan struct{})

	if total > 4096 {
		go func() {
			t := time.NewTicker(time.Second)
			defer t.Stop()
			for {
				select {
				case <-stop:
					fmt.Fprint(os.Stderr, "\r\033[K")
					return
				case <-t.C:
					fmt.Fprintf(os.Stderr, "\r%d / %d probes", atomic.LoadInt64(&done), total)
				}
			}
		}()
	}

	start := time.Now()
	findings := scan.Scan(hosts, portsList, opts, func(r model.Result) {
		atomic.AddInt64(&done, 1)
		counts[r.State]++
	})
	elapsed := time.Since(start)
	close(stop)

	switch *format {
	case "csv":
		err = report.WriteCSV(w, findings)
	case "json":
		err = report.WriteJSON(w, findings)
	default:
		report.Report(w, findings, counts, elapsed, total)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
