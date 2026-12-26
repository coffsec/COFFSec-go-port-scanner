package probe

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"net"
	"ports/internal/model"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var httpPorts = map[int]bool{
	80: true, 3000: true, 5000: true, 8000: true, 8008: true,
	8080: true, 8888: true, 9000: true, 9001: true,
}

var tlsPorts = map[int]bool{
	443: true, 465: true, 636: true, 990: true,
	993: true, 995: true, 8443: true,
}

// maxResponseBytes is a safety cap, not a display limit: a service that
// streams forever must not be able to fill the scanner's memory. At 16 MiB
// it is far beyond any normal banner or page, and hitting it is reported
// in ResponseTruncated rather than silently clipping the content.
const maxResponseBytes = 16 << 20

// inspect reads everything a service volunteers: a greeting, or the full
// HTTP response to the smallest request that might get an answer.
func inspect(conn net.Conn, host string, port int, timeout time.Duration) (string, *model.Detail) {
	if tlsPorts[port] {
		return inspectTLS(conn, host, timeout)
	}

	if httpPorts[port] {
		conn.SetDeadline(time.Now().Add(timeout))
		fmt.Fprintf(conn, "GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: ports/1.0\r\nAccept: */*\r\n\r\n", host)
	}

	raw, truncated := readResponse(conn, timeout)
	if len(raw) == 0 {
		return "", nil
	}
	return readContent(raw, truncated)
}

func inspectTLS(conn net.Conn, host string, timeout time.Duration) (string, *model.Detail) {
	conn.SetDeadline(time.Now().Add(timeout))
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: host})
	if err := tc.Handshake(); err != nil {
		return "", nil
	}

	state := tc.ConnectionState()
	d := &model.Detail{TLS: &model.TLSCert{Version: tls.VersionName(state.Version)}}

	if len(state.PeerCertificates) > 0 {
		c := state.PeerCertificates[0]
		d.TLS.Subject = c.Subject.CommonName
		d.TLS.Issuer = c.Issuer.CommonName
		d.TLS.Expires = c.NotAfter.UTC().Format("2006-01-02")
		if len(c.DNSNames) > 0 {
			d.TLS.Names = c.DNSNames
		}
	}

	banner := d.TLS.Version
	if d.TLS.Subject != "" {
		banner += " " + d.TLS.Subject
	}

	// an https port usually answers a request too, and that is where the
	// Server header, the page title and the full response live
	tc.SetDeadline(time.Now().Add(timeout))
	fmt.Fprintf(tc, "GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: ports/1.0\r\n\r\n", host)

	if raw, truncated := readResponse(tc, timeout); len(raw) > 0 {
		if _, http := readContent(raw, truncated); http != nil {
			d.Server = http.Server
			d.Title = http.Title
			d.Bytes = http.Bytes
			d.Response = http.Response
			d.ResponseTruncated = http.ResponseTruncated
		}
	}
	return banner, d
}

// readResponse reads a response to its end instead of taking the first
// packet. It stops when the peer closes, when an HTTP response is complete
// by its own Content-Length or chunked framing, or when no more bytes
// arrive within the probe timeout (a greeting service that holds the
// connection open waiting for input). A generous overall window lets a
// large page finish even when the per-probe timeout is short; the timeout
// governs the wait for the first byte and for each following chunk.
func readResponse(conn net.Conn, timeout time.Duration) ([]byte, bool) {
	if timeout <= 0 {
		timeout = 300 * time.Millisecond
	}
	overall := 20 * timeout
	if overall < 10*time.Second {
		overall = 10 * time.Second
	}
	if overall > time.Minute {
		overall = time.Minute
	}
	overallDeadline := time.Now().Add(overall)

	var data []byte
	buf := make([]byte, 32<<10)
	for {
		deadline := time.Now().Add(timeout)
		boundedByOverall := false
		if deadline.After(overallDeadline) {
			deadline = overallDeadline
			boundedByOverall = true
		}
		conn.SetDeadline(deadline)

		n, err := conn.Read(buf)
		if n > 0 {
			if len(data)+n > maxResponseBytes {
				data = append(data, buf[:maxResponseBytes-len(data)]...)
				return data, true
			}
			data = append(data, buf[:n]...)
			if httpComplete(data) {
				return data, false
			}
		}
		if err != nil {
			// EOF and an idle timeout both mean the response is over.
			// Running out of the overall window mid-stream does not.
			return data, boundedByOverall && isTimeout(err) && len(data) > 0
		}
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// httpComplete reports whether data holds a whole HTTP response, so a
// keep-alive server does not have to be waited out. Anything that is not
// HTTP, or HTTP without length framing, is read to close or idle instead.
func httpComplete(data []byte) bool {
	if !bytes.HasPrefix(data, []byte("HTTP/")) {
		return false
	}
	headEnd, sep := headerEnd(data)
	if headEnd < 0 {
		return false
	}
	body := data[headEnd+sep:]

	lines := strings.Split(string(data[:headEnd]), "\n")
	if fields := strings.Fields(lines[0]); len(fields) >= 2 {
		if code, err := strconv.Atoi(fields[1]); err == nil && (code == 204 || code == 304) {
			return true
		}
	}

	contentLength := -1
	chunked := false
	for _, line := range lines[1:] {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "content-length":
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				contentLength = n
			}
		case "transfer-encoding":
			if strings.Contains(strings.ToLower(v), "chunked") {
				chunked = true
			}
		}
	}

	if chunked {
		return chunksComplete(body)
	}
	return contentLength >= 0 && len(body) >= contentLength
}

func headerEnd(data []byte) (int, int) {
	if i := bytes.Index(data, []byte("\r\n\r\n")); i >= 0 {
		return i, 4
	}
	if i := bytes.Index(data, []byte("\n\n")); i >= 0 {
		return i, 2
	}
	return -1, 0
}

func chunksComplete(body []byte) bool {
	for {
		i := bytes.Index(body, []byte("\r\n"))
		if i < 0 {
			return false
		}
		sizeText, _, _ := strings.Cut(string(body[:i]), ";")
		size, err := strconv.ParseInt(strings.TrimSpace(sizeText), 16, 64)
		if err != nil {
			return false
		}
		body = body[i+2:]
		if size == 0 {
			// trailers, if any, end with an empty line
			return bytes.HasPrefix(body, []byte("\r\n")) || bytes.Contains(body, []byte("\r\n\r\n"))
		}
		if int64(len(body)) < size+2 {
			return false
		}
		body = body[size+2:]
	}
}

func readContent(raw []byte, truncated bool) (string, *model.Detail) {
	d := &model.Detail{
		Server:            headerValue(raw, "Server"),
		Title:             titleOf(raw),
		Bytes:             len(raw),
		Response:          displayResponse(raw),
		ResponseTruncated: truncated,
	}

	banner := d.Server
	if banner == "" {
		banner = firstLine(string(raw))
	}
	return banner, d
}

// displayResponse renders every byte of the response: text exactly as sent,
// including its line breaks, and any byte that is not printable text as a
// \xNN escape, so binary content is shown in full rather than dropped or
// mangled into replacement characters.
func displayResponse(raw []byte) string {
	var b strings.Builder
	b.Grow(len(raw))
	for len(raw) > 0 {
		r, size := utf8.DecodeRune(raw)
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, "\\x%02x", raw[0])
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(byte(r))
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "\\x%02x", raw[0])
		default:
			b.WriteRune(r)
		}
		raw = raw[size:]
	}
	return b.String()
}

func headerValue(raw []byte, name string) string {
	head := raw
	if end, _ := headerEnd(raw); end >= 0 {
		head = raw[:end]
	} else if len(head) > 64<<10 {
		head = head[:64<<10]
	}
	for _, line := range strings.Split(string(head), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func titleOf(raw []byte) string {
	// the title lives in the head; searching the first megabyte is plenty
	// and keeps a huge body from being lower-cased just to summarise it
	head := raw
	if len(head) > 1<<20 {
		head = head[:1<<20]
	}
	lower := bytes.ToLower(head)
	start := bytes.Index(lower, []byte("<title>"))
	if start < 0 {
		return ""
	}
	body := head[start+len("<title>"):]
	if end := bytes.Index(bytes.ToLower(body), []byte("</title>")); end >= 0 {
		body = body[:end]
	}
	return clip(string(body), 120)
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return clip(s, 120)
}

func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}
