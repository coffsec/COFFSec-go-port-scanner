// Package model holds the types every other package agrees on: what a
// target is, how a scan is configured, and what a probe found. It depends
// on nothing else in the project, so probe, scan, report and web can all
// share these types without import cycles.
package model

import "time"

// Target is one host:port to probe.
type Target struct {
	IP   string
	Port int
}

// Options configures a scan run.
type Options struct {
	Proto   string
	Workers int
	Timeout time.Duration
	All     bool
}

// NormProto maps user input to a protocol the scanner implements,
// defaulting to tcp connect.
func NormProto(p string) string {
	switch p {
	case "udp", "icmp", "syn":
		return p
	default:
		return "tcp"
	}
}

// Result is one probe's verdict. Banner is the one-line summary; Detail
// carries the complete response content behind it.
type Result struct {
	IP      string  `json:"ip"`
	Port    int     `json:"port"`
	Proto   string  `json:"proto"`
	State   string  `json:"state"`
	Service string  `json:"service,omitempty"`
	Banner  string  `json:"banner,omitempty"`
	Detail  *Detail `json:"detail,omitempty"`
	RTT     string  `json:"rtt,omitempty"`
}

// Detail is what the port said back. Response is the complete response
// content, quoted from the wire and never interpreted: it is evidence, not
// a version match. Server, Title and the banner are summaries of it.
type Detail struct {
	Server   string `json:"server,omitempty"`
	Title    string `json:"title,omitempty"`
	Bytes    int    `json:"bytes,omitempty"`
	Response string `json:"response,omitempty"`
	// ResponseTruncated is set only when the safety cap stopped the read,
	// so a partial response is never passed off as the whole thing.
	ResponseTruncated bool     `json:"response_truncated,omitempty"`
	TLS               *TLSCert `json:"tls,omitempty"`
}

// TLSCert is the certificate a TLS service presented, quoted as sent.
type TLSCert struct {
	Version string   `json:"version"`
	Subject string   `json:"subject,omitempty"`
	Issuer  string   `json:"issuer,omitempty"`
	Expires string   `json:"expires,omitempty"`
	Names   []string `json:"names,omitempty"`
}

// IsFinding reports whether a result belongs in the findings list, as
// opposed to a closed or filtered port that only -all keeps.
func IsFinding(r Result) bool {
	switch r.State {
	case "open", "open|filtered", "up":
		return true
	}
	return false
}
