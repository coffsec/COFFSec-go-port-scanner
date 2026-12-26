package probe

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// serve writes chunks to one end of a pipe, optionally holding the
// connection open afterwards like a greeting service waiting for input.
func serve(t *testing.T, chunks []string, holdOpen bool) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		for _, c := range chunks {
			if _, err := server.Write([]byte(c)); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !holdOpen {
			server.Close()
		}
	}()
	t.Cleanup(func() { client.Close(); server.Close() })
	return client
}

func TestReadResponseFullHTTPBody(t *testing.T) {
	body := strings.Repeat("0123456789abcdef", 20000) + "END-MARKER" // 320 KB
	head := fmt.Sprintf("HTTP/1.1 200 OK\r\nServer: test\r\nContent-Length: %d\r\n\r\n", len(body))
	var chunks []string
	full := head + body
	for len(full) > 0 {
		n := 4096
		if len(full) < n {
			n = len(full)
		}
		chunks = append(chunks, full[:n])
		full = full[n:]
	}
	// holdOpen: Content-Length framing must end the read, not the close
	raw, truncated := readResponse(serve(t, chunks, true), 300*time.Millisecond)
	if truncated {
		t.Fatal("response marked truncated")
	}
	if len(raw) != len(head)+len(body) {
		t.Fatalf("got %d bytes, want %d", len(raw), len(head)+len(body))
	}
	if !strings.HasSuffix(string(raw), "END-MARKER") {
		t.Fatal("end of response missing")
	}
	_, d := readContent(raw, truncated)
	if d.Response != head+body {
		t.Fatal("detail.response is not the complete response")
	}
	if d.Bytes != len(head)+len(body) || d.Server != "test" {
		t.Fatalf("detail = %+v", d)
	}
}

func TestReadResponseChunked(t *testing.T) {
	part := strings.Repeat("x", 5000)
	chunks := []string{
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
		fmt.Sprintf("%x\r\n%s\r\n", len(part), part),
		fmt.Sprintf("%x\r\n%s\r\n", len(part), part),
		"0\r\n\r\n",
	}
	raw, truncated := readResponse(serve(t, chunks, true), 300*time.Millisecond)
	if truncated || strings.Count(string(raw), part) != 2 || !strings.HasSuffix(string(raw), "0\r\n\r\n") {
		t.Fatalf("chunked response incomplete: %d bytes truncated=%v", len(raw), truncated)
	}
}

func TestReadResponseGreetingHeldOpen(t *testing.T) {
	banner := "SSH-2.0-OpenSSH_9.6\r\n" + strings.Repeat("more banner text\r\n", 100)
	raw, truncated := readResponse(serve(t, []string{banner}, true), 150*time.Millisecond)
	if truncated || string(raw) != banner {
		t.Fatalf("greeting = %q truncated=%v", raw, truncated)
	}
}

func TestDisplayResponseEscapesBinary(t *testing.T) {
	got := displayResponse([]byte("ok\r\n\x00\xff\x1b[31mred"))
	want := "ok\r\n\\x00\\xff\\x1b[31mred"
	if got != want {
		t.Fatalf("displayResponse = %q, want %q", got, want)
	}
}
