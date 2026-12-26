// Package web is the management portal: one embedded page, a JSON API
// for starting and polling scans, and CSV/JSON export. It owns no scanning
// logic; it wires target parsing, scan and report together over HTTP.
package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"ports/internal/model"
	"ports/internal/probe"
	"ports/internal/scan"
	"ports/internal/target"
	"sync"
	"time"
)

const maxFindings = 50000

type job struct {
	mu       sync.Mutex
	done     bool
	probes   int
	scanned  int
	hosts    int
	up       int
	dropped  int
	all      bool
	counts   map[string]int
	findings []model.Result
	started  time.Time
	target   string
	proto    string
}

var (
	jobsMu sync.Mutex
	jobs   = map[string]*job{}
)

type scanRequest struct {
	Targets   string `json:"targets"`
	Ports     string `json:"ports"`
	Proto     string `json:"proto"`
	Workers   int    `json:"workers"`
	TimeoutMS int    `json:"timeout_ms"`
	Discovery bool   `json:"discovery"`
	All       bool   `json:"all"`
}

func startScan(w http.ResponseWriter, r *http.Request) {
	var req scanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}

	hosts, err := target.ParseTargets(req.Targets)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}

	proto := model.NormProto(req.Proto)

	list := []int{0}
	if proto != "icmp" {
		if list, err = target.ParsePorts(req.Ports); err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
	}

	if probes := len(hosts) * len(list); probes > 20000000 {
		fail(w, http.StatusBadRequest, fmt.Errorf("%d probes: narrow the ports or the range", probes))
		return
	}

	if proto == "syn" {
		if err := probe.CheckSYN(); err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
	}

	opts := model.Options{
		Proto:   proto,
		Workers: clamp(req.Workers, 50, 4000, 2000),
		Timeout: time.Duration(clamp(req.TimeoutMS, 50, 5000, 300)) * time.Millisecond,
		All:     req.All,
	}

	j := &job{
		probes:  len(hosts) * len(list),
		hosts:   len(hosts),
		all:     req.All,
		counts:  map[string]int{},
		started: time.Now(),
		target:  req.Targets,
		proto:   proto,
	}
	id := fmt.Sprintf("%d", time.Now().UnixNano())
	probes := j.probes

	jobsMu.Lock()
	jobs[id] = j
	jobsMu.Unlock()

	go func() {
		if req.Discovery && proto != "icmp" {
			hosts = scan.Discover(hosts, opts, j.recordHost)
			j.mu.Lock()
			j.probes = len(hosts) * len(list)
			j.mu.Unlock()
		}

		findings := scan.Scan(hosts, list, opts, j.record)

		j.mu.Lock()
		j.findings = findings
		j.done = true
		j.mu.Unlock()
	}()

	respond(w, map[string]any{"id": id, "probes": probes})
}

func (j *job) record(r model.Result) {
	j.mu.Lock()
	j.scanned++
	j.counts[r.State]++

	if model.IsFinding(r) || j.all {
		if len(j.findings) < maxFindings {
			j.findings = append(j.findings, r)
		} else {
			j.dropped++
		}
	}
	j.mu.Unlock()
}

// recordHost keeps discovery results out of the findings table: an up host is
// not an open port, it is the reason the ports got scanned at all.
func (j *job) recordHost(r model.Result) {
	j.mu.Lock()
	j.counts[r.State]++
	if r.State == "up" {
		j.up++
	}
	j.mu.Unlock()
}
