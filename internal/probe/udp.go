package probe

import (
	"net"
	"ports/internal/model"
	"strconv"
	"time"
)

// ProbeUDP sends a payload the service might answer, because UDP has no
// handshake to complete. Silence is the honest answer for most ports.
func ProbeUDP(t model.Target, timeout time.Duration) model.Result {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(t.IP, strconv.Itoa(t.Port)), timeout)
	if err != nil {
		return model.Result{IP: t.IP, Port: t.Port, Proto: "udp", State: "filtered"}
	}
	defer conn.Close()

	start := time.Now()
	conn.SetDeadline(time.Now().Add(timeout))
	conn.Write(udpPayload(t.Port))

	// a UDP response is one datagram: size for the largest one there is
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		// an ICMP port-unreachable surfaces here as ECONNREFUSED on a
		// connected UDP socket: that is the closest thing UDP has to "closed"
		if IsRefused(err) {
			return model.Result{IP: t.IP, Port: t.Port, Proto: "udp", State: "closed"}
		}
		return model.Result{IP: t.IP, Port: t.Port, Proto: "udp", State: "open|filtered"}
	}

	raw := string(buf[:n])
	return model.Result{
		IP:      t.IP,
		Port:    t.Port,
		Proto:   "udp",
		State:   "open",
		Service: serviceFor(t.Port),
		Banner:  firstLine(raw),
		Detail:  &model.Detail{Bytes: n, Response: displayResponse(buf[:n])},
		RTT:     time.Since(start).Round(time.Microsecond).String(),
	}
}

func udpPayload(port int) []byte {
	switch port {
	case 53:
		// DNS version.bind, class CHAOS
		q := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
		q = append(q, 7)
		q = append(q, "version"...)
		q = append(q, 4)
		q = append(q, "bind"...)
		return append(q, 0x00, 0x10, 0x00, 0x03)
	case 123:
		// NTP client request: 48 bytes, first byte the mode
		return append([]byte{0x1b}, make([]byte, 47)...)
	default:
		return []byte("\r\n")
	}
}
