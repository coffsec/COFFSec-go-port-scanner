// Package report renders findings for humans (the CLI table, with the
// full response under each finding) and for machines (CSV and JSON).
package report

import (
	"fmt"
	"io"
	"ports/internal/model"
	"sort"
	"strconv"
	"strings"
	"time"
)

func Report(w io.Writer, findings []model.Result, counts map[string]int, elapsed time.Duration, probes int) {
	for _, r := range findings {
		fmt.Fprintf(w, "%-15s %-5s %-4s %-13s %-9s %s %s\n",
			r.IP, portCell(r.Port), r.Proto, r.State, r.Service, r.Banner, r.RTT)

		if line := detailLine(r.Detail); line != "" {
			fmt.Fprintf(w, "%-15s %-5s %-4s %s\n", "", "", "", line)
		}
		if r.Detail != nil && r.Detail.Response != "" {
			note := ""
			if r.Detail.ResponseTruncated {
				note = ", truncated at the safety cap"
			}
			fmt.Fprintf(w, "--- response %s:%s (%d bytes%s) ---\n", r.IP, portCell(r.Port), r.Detail.Bytes, note)
			fmt.Fprint(w, r.Detail.Response)
			if !strings.HasSuffix(r.Detail.Response, "\n") {
				fmt.Fprintln(w)
			}
			fmt.Fprintln(w, "--- end response ---")
		}
	}

	fmt.Fprintf(w, "\n%d probes in %.2fs — %s\n", probes, elapsed.Seconds(), summary(counts))
}

func portCell(port int) string {
	if port == 0 {
		return "-"
	}
	return strconv.Itoa(port)
}

// detailLine prints what the service volunteered, quoted rather than judged.
func detailLine(d *model.Detail) string {
	if d == nil {
		return ""
	}
	var parts []string
	if d.Server != "" {
		parts = append(parts, "server: "+d.Server)
	}
	if d.Title != "" {
		parts = append(parts, "title: "+d.Title)
	}
	if d.TLS != nil {
		if d.TLS.Subject != "" {
			parts = append(parts, "cert: "+d.TLS.Subject)
		}
		if d.TLS.Issuer != "" {
			parts = append(parts, "issuer: "+d.TLS.Issuer)
		}
		if d.TLS.Expires != "" {
			parts = append(parts, "expires: "+d.TLS.Expires)
		}
	}
	if d.Bytes > 0 {
		parts = append(parts, fmt.Sprintf("%d bytes", d.Bytes))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " · ")
}

// summary prints every state the run produced, so udp's open|filtered and
// icmp's up/down need no special cases here.
func summary(counts map[string]int) string {
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d %s", counts[k], k))
	}
	if len(parts) == 0 {
		return "nothing scanned"
	}
	return strings.Join(parts, " · ")
}
