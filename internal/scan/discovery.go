package scan

import (
	"net"
	"ports/internal/model"
	"ports/internal/probe"
	"sort"
	"strconv"
	"sync"
	"time"
)

// discoveryPorts are cheap probes that prove a host is there. A refused
// connection counts: the RST came from the host, which is all a ping is for.
var discoveryPorts = []int{80, 443, 22, 445, 3389}

// Discover returns the hosts that answered, in the order they were given.
// -Pn skips this entirely, which is the right answer behind a cloud security
// group that drops echo and answers nothing else.
func Discover(hosts []string, opts model.Options, sink func(model.Result)) []string {
	order := make(map[string]int, len(hosts))
	for i, h := range hosts {
		order[h] = i
	}

	workers := opts.Workers
	if workers > 512 {
		workers = 512
	}
	if workers > len(hosts) {
		workers = len(hosts)
	}
	if workers < 1 {
		workers = 1
	}

	timeout := opts.Timeout
	if timeout > 500*time.Millisecond {
		timeout = 500 * time.Millisecond
	}

	jobs := make(chan string)
	out := make(chan model.Result, 128)
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range jobs {
				start := time.Now()
				state := "down"
				if hostUp(h, timeout) {
					state = "up"
				}
				out <- model.Result{
					IP:    h,
					Proto: "icmp",
					State: state,
					RTT:   time.Since(start).Round(time.Microsecond).String(),
				}
			}
		}()
	}

	go func() {
		for _, h := range hosts {
			jobs <- h
		}
		close(jobs)
	}()

	go func() {
		wg.Wait()
		close(out)
	}()

	up := make([]string, 0, len(hosts))
	for r := range out {
		if sink != nil {
			sink(r)
		}
		if r.State == "up" {
			up = append(up, r.IP)
		}
	}

	sort.Slice(up, func(i, j int) bool { return order[up[i]] < order[up[j]] })
	return up
}

// hostUp tries the cheap TCP probes first, because they need no privilege and
// a refused connection is as good a sign of life as a reply. ICMP comes last.
func hostUp(ip string, timeout time.Duration) bool {
	for _, port := range discoveryPorts {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(port)), timeout)
		if err == nil {
			conn.Close()
			return true
		}
		if probe.IsRefused(err) {
			return true
		}
	}
	return probe.Ping(model.Target{IP: ip}, timeout).State == "up"
}
