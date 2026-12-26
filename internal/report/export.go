package report

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"ports/internal/model"
	"strconv"
)

// Every row is keyed by ip, so a CSV joins straight onto an asset inventory.
// The content columns are the difference between "443 open" and a ticket
// somebody can act on.
var csvHead = []string{
	"ip", "port", "proto", "state", "service", "banner",
	"server", "title", "tls", "expires", "response", "response_truncated", "rtt",
}

func WriteCSV(w io.Writer, results []model.Result) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(csvHead); err != nil {
		return err
	}
	for _, r := range results {
		if err := cw.Write(row(r)); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func row(r model.Result) []string {
	port := ""
	if r.Port > 0 {
		port = strconv.Itoa(r.Port)
	}

	server, title, tlsName, expires, response, truncated := "", "", "", "", "", ""
	if r.Detail != nil {
		server = r.Detail.Server
		title = r.Detail.Title
		response = r.Detail.Response
		if r.Detail.ResponseTruncated {
			truncated = "true"
		}
		if r.Detail.TLS != nil {
			tlsName = r.Detail.TLS.Version
			expires = r.Detail.TLS.Expires
		}
	}

	return []string{
		r.IP, port, r.Proto, r.State, r.Service, r.Banner,
		server, title, tlsName, expires, response, truncated, r.RTT,
	}
}

func WriteJSON(w io.Writer, results []model.Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(results)
}
