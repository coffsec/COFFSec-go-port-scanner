package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"ports/internal/model"
	"ports/internal/report"
	"sort"
	"strconv"
	"time"
)

func pollScan(w http.ResponseWriter, r *http.Request) {
	j := lookup(r.PathValue("id"))
	if j == nil {
		fail(w, http.StatusNotFound, errors.New("no such scan"))
		return
	}

	j.mu.Lock()
	defer j.mu.Unlock()

	// Results carry the full response content, so polling sends only what
	// the portal has not seen yet (?since=N) instead of re-sending every
	// response every 500ms. The one exception is the finished list: it is
	// sorted, so it replaces the in-arrival-order list in one reset.
	const maxShown = 5000
	since, _ := strconv.Atoi(r.URL.Query().Get("since"))
	if since < 0 || since > len(j.findings) {
		since = 0
	}
	reset := j.done && r.URL.Query().Get("final") != "1"
	var shown []model.Result
	shownCount := since
	if reset {
		shown = j.findings
		if len(shown) > maxShown {
			shown = shown[:maxShown]
		}
		shownCount = len(shown)
	} else if since < maxShown && since < len(j.findings) {
		end := len(j.findings)
		if end > maxShown {
			end = maxShown
		}
		shown = j.findings[since:end]
		shownCount = end
	}
	if shown == nil {
		shown = []model.Result{}
	}

	respond(w, map[string]any{
		"done":     j.done,
		"reset":    reset,
		"elapsed":  time.Since(j.started).Seconds(),
		"probes":   j.probes,
		"scanned":  j.scanned,
		"hosts":    j.hosts,
		"up":       j.up,
		"counts":   j.counts,
		"findings": len(j.findings),
		"dropped":  j.dropped,
		"shown":    shownCount,
		"target":   j.target,
		"proto":    j.proto,
		"results":  shown,
	})
}

// listScans feeds the dashboard: this session only, newest first.
func listScans(w http.ResponseWriter, r *http.Request) {
	jobsMu.Lock()
	out := make([]map[string]any, 0, len(jobs))
	for id, j := range jobs {
		j.mu.Lock()
		out = append(out, map[string]any{
			"id":       id,
			"target":   j.target,
			"proto":    j.proto,
			"probes":   j.probes,
			"scanned":  j.scanned,
			"findings": len(j.findings),
			"up":       j.up,
			"done":     j.done,
			"elapsed":  time.Since(j.started).Seconds(),
			"started":  j.started.Unix(),
		})
		j.mu.Unlock()
	}
	jobsMu.Unlock()

	sort.Slice(out, func(i, k int) bool {
		return out[i]["started"].(int64) > out[k]["started"].(int64)
	})
	if len(out) > 20 {
		out = out[:20]
	}
	respond(w, out)
}

func exportScan(w http.ResponseWriter, r *http.Request) {
	j := lookup(r.PathValue("id"))
	if j == nil {
		fail(w, http.StatusNotFound, errors.New("no such scan"))
		return
	}

	j.mu.Lock()
	defer j.mu.Unlock()

	format := r.URL.Query().Get("format")
	if format != "csv" && format != "json" {
		format = "csv"
	}

	name := "scan-" + r.PathValue("id") + "." + format
	w.Header().Set("content-disposition", "attachment; filename="+name)

	if format == "csv" {
		w.Header().Set("content-type", "text/csv")
		report.WriteCSV(w, j.findings)
		return
	}
	w.Header().Set("content-type", "application/json")
	report.WriteJSON(w, j.findings)
}

func lookup(id string) *job {
	jobsMu.Lock()
	defer jobsMu.Unlock()
	return jobs[id]
}

func clamp(v, lo, hi, def int) int {
	if v < lo || v > hi {
		return def
	}
	return v
}

func respond(w http.ResponseWriter, body any) {
	w.Header().Set("content-type", "application/json")
	json.NewEncoder(w).Encode(body)
}

func fail(w http.ResponseWriter, code int, err error) {
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}
