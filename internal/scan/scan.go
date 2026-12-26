// Package scan runs probes at scale: host discovery, then a worker pool
// over the host-by-port cross product, keeping only findings.
package scan

import (
	"bytes"
	"net"
	"ports/internal/model"
	"ports/internal/probe"
	"sort"
	"sync"
)

// Scan feeds every host and port through a fixed pool. The cross product is
// never built: jobs are produced as workers ask for them, so a /12 costs the
// same memory as one host. Only findings are kept.
func Scan(hosts []string, ports []int, opts model.Options, sink func(model.Result)) []model.Result {
	workers := opts.Workers
	if n := len(hosts) * len(ports); n > 0 && workers > n {
		workers = n
	}
	if workers < 1 {
		workers = 1
	}

	jobs := make(chan model.Target)
	out := make(chan model.Result, 1024)
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				out <- probe.Probe(t, opts)
			}
		}()
	}

	go func() {
		for _, h := range hosts {
			for _, p := range ports {
				jobs <- model.Target{IP: h, Port: p}
			}
		}
		close(jobs)
	}()

	go func() {
		wg.Wait()
		close(out)
	}()

	findings := make([]model.Result, 0, 256)
	for r := range out {
		if sink != nil {
			sink(r)
		}
		if opts.All || model.IsFinding(r) {
			findings = append(findings, r)
		}
	}
	sortResults(findings)
	return findings
}

func sortResults(rs []model.Result) {
	sort.Slice(rs, func(i, j int) bool {
		a := net.ParseIP(rs[i].IP).To16()
		b := net.ParseIP(rs[j].IP).To16()
		if c := bytes.Compare(a, b); c != 0 {
			return c < 0
		}
		return rs[i].Port < rs[j].Port
	})
}
