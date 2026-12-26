package probe

import (
	"encoding/binary"
	"net"
	"os"
	"ports/internal/model"
	"time"
)

// Ping is host discovery, not port scanning. Raw sockets need root, or
// CAP_NET_RAW on Linux.
func Ping(t model.Target, timeout time.Duration) model.Result {
	conn, err := net.Dial("ip4:icmp", t.IP)
	if err != nil {
		return model.Result{IP: t.IP, Proto: "icmp", State: "needs root: " + err.Error()}
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(timeout))

	id := uint16(os.Getpid() & 0xffff)
	start := time.Now()
	if _, err := conn.Write(echoRequest(id, 1)); err != nil {
		return model.Result{IP: t.IP, Proto: "icmp", State: "down"}
	}

	buf := make([]byte, 1500)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return model.Result{IP: t.IP, Proto: "icmp", State: "down"}
		}
		// echo reply is type 0, and the id has to be ours
		if n >= 8 && buf[0] == 0 && binary.BigEndian.Uint16(buf[4:6]) == id {
			return model.Result{
				IP:    t.IP,
				Proto: "icmp",
				State: "up",
				RTT:   time.Since(start).Round(time.Microsecond).String(),
			}
		}
	}
}

func echoRequest(id, seq uint16) []byte {
	msg := make([]byte, 8+16)
	msg[0] = 8 // echo request
	binary.BigEndian.PutUint16(msg[4:6], id)
	binary.BigEndian.PutUint16(msg[6:8], seq)
	copy(msg[8:], "ports-scanner-01")
	binary.BigEndian.PutUint16(msg[2:4], checksum(msg))
	return msg
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
