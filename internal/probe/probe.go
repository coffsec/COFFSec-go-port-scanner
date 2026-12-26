// Package probe talks to one target at a time: TCP connect, UDP, ICMP
// echo and raw SYN, plus reading the complete response content a service
// volunteers. Concurrency lives in internal/scan; this package is the
// per-port evidence gathering.
package probe

import (
	"net"
	"ports/internal/model"
	"strconv"
	"time"
)

var services = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
	80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb",
	3306: "mysql", 3389: "rdp", 5432: "postgres", 6379: "redis",
	8080: "http-alt", 8443: "https-alt", 27017: "mongodb",
}

func serviceFor(port int) string {
	return services[port]
}

func Probe(t model.Target, opts model.Options) model.Result {
	switch opts.Proto {
	case "udp":
		return ProbeUDP(t, opts.Timeout)
	case "icmp":
		return Ping(t, opts.Timeout)
	case "syn":
		return ProbeSYN(t, opts.Timeout)
	default:
		return ProbeTCP(t, opts.Timeout)
	}
}

func ProbeTCP(t model.Target, timeout time.Duration) model.Result {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(t.IP, strconv.Itoa(t.Port)), timeout)
	if err != nil {
		if IsRefused(err) {
			return model.Result{IP: t.IP, Port: t.Port, Proto: "tcp", State: "closed"}
		}
		return model.Result{IP: t.IP, Port: t.Port, Proto: "tcp", State: "filtered"}
	}
	defer conn.Close()

	banner, detail := inspect(conn, t.IP, t.Port, timeout)

	return model.Result{
		IP:      t.IP,
		Port:    t.Port,
		Proto:   "tcp",
		State:   "open",
		Service: serviceFor(t.Port),
		Banner:  banner,
		Detail:  detail,
		RTT:     time.Since(start).Round(time.Microsecond).String(),
	}
}
