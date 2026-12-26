//go:build !windows

package probe

import (
	"encoding/binary"
	"errors"
	"net"
	"ports/internal/model"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// synEngine is one half-open scanner: a raw socket that sends a hand-built
// SYN, and a raw socket that reads every TCP packet the kernel sees. Replies
// are matched to probes by our own source port.
type synEngine struct {
	sendFD int
	recvFD int

	mu      sync.Mutex
	pending map[uint16]chan byte

	sport uint32

	srcMu  sync.Mutex
	srcFor map[string]net.IP
}

var (
	synOnce sync.Once
	synEng  *synEngine
	synErr  error
)

func synScanner() (*synEngine, error) {
	synOnce.Do(func() {
		synEng, synErr = newSynEngine()
	})
	return synEng, synErr
}

func newSynEngine() (*synEngine, error) {
	send, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		return nil, errors.New("syn scan needs root or CAP_NET_RAW: " + err.Error())
	}
	if err := syscall.SetsockoptInt(send, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1); err != nil {
		syscall.Close(send)
		return nil, err
	}

	recv, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		syscall.Close(send)
		return nil, errors.New("syn scan needs root or CAP_NET_RAW: " + err.Error())
	}

	e := &synEngine{
		sendFD:  send,
		recvFD:  recv,
		pending: map[uint16]chan byte{},
		srcFor:  map[string]net.IP{},
	}
	go e.reader()
	return e, nil
}

// reader parses every inbound TCP packet and hands the answer to whichever
// probe is waiting on that source port. Everything else is dropped.
func (e *synEngine) reader() {
	buf := make([]byte, 1500)
	for {
		n, _, err := syscall.Recvfrom(e.recvFD, buf, 0)
		if err != nil {
			return
		}

		ihl := int(buf[0]&0x0f) * 4
		if n < ihl+20 || buf[9] != syscall.IPPROTO_TCP {
			continue
		}

		seg := buf[ihl:n]
		sport := binary.BigEndian.Uint16(seg[2:4])
		flags := seg[13]

		e.mu.Lock()
		ch, ok := e.pending[sport]
		e.mu.Unlock()
		if !ok {
			continue
		}

		switch {
		case flags&0x04 != 0: // RST: the port is closed
			select {
			case ch <- 'c':
			default:
			}
		case flags&0x12 == 0x12: // SYN-ACK: the port is open
			select {
			case ch <- 'o':
			default:
			}
		}
	}
}

// ProbeSYN sends a SYN and reads the verdict without completing a handshake.
// The kernel never saw the SYN, so it answers the SYN-ACK with a RST: the
// connection is closed before it existed, and no conntrack entry is left.
func ProbeSYN(t model.Target, timeout time.Duration) model.Result {
	e, err := synScanner()
	if err != nil {
		return model.Result{IP: t.IP, Port: t.Port, Proto: "syn", State: "needs root"}
	}

	dst := net.ParseIP(t.IP).To4()
	if dst == nil {
		return model.Result{IP: t.IP, Port: t.Port, Proto: "syn", State: "unsupported"}
	}

	src := e.sourceFor(dst)
	if src == nil {
		return model.Result{IP: t.IP, Port: t.Port, Proto: "syn", State: "filtered"}
	}

	sport := e.nextPort()
	ch := make(chan byte, 1)

	e.mu.Lock()
	e.pending[sport] = ch
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.pending, sport)
		e.mu.Unlock()
	}()

	start := time.Now()
	if err := e.send(src, dst, sport, uint16(t.Port)); err != nil {
		return model.Result{IP: t.IP, Port: t.Port, Proto: "syn", State: "filtered"}
	}

	select {
	case answer := <-ch:
		state := "closed"
		if answer == 'o' {
			state = "open"
		}
		return model.Result{
			IP:      t.IP,
			Port:    t.Port,
			Proto:   "syn",
			State:   state,
			Service: serviceFor(t.Port),
			RTT:     time.Since(start).Round(time.Microsecond).String(),
		}
	case <-time.After(timeout):
		return model.Result{IP: t.IP, Port: t.Port, Proto: "syn", State: "filtered"}
	}
}

func (e *synEngine) send(src, dst net.IP, sport, dport uint16) error {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	binary.BigEndian.PutUint32(tcp[4:8], uint32(time.Now().UnixNano()))
	tcp[12] = 5 << 4 // data offset: five words, no options
	tcp[13] = 0x02   // SYN
	binary.BigEndian.PutUint16(tcp[14:16], 64240)
	binary.BigEndian.PutUint16(tcp[16:18], tcpChecksum(src, dst, tcp))

	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(tcp)))
	ip[8] = 64
	ip[9] = syscall.IPPROTO_TCP
	copy(ip[12:16], src.To4())
	copy(ip[16:20], dst.To4())
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip))

	pkt := append(ip, tcp...)
	sa := &syscall.SockaddrInet4{}
	copy(sa.Addr[:], dst.To4())
	return syscall.Sendto(e.sendFD, pkt, 0, sa)
}

// tcpChecksum covers a pseudo-header, because TCP unlike ICMP does not trust
// the IP header to carry the addresses.
func tcpChecksum(src, dst net.IP, seg []byte) uint16 {
	s := src.To4()
	d := dst.To4()

	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(s[0:2]))
	sum += uint32(binary.BigEndian.Uint16(s[2:4]))
	sum += uint32(binary.BigEndian.Uint16(d[0:2]))
	sum += uint32(binary.BigEndian.Uint16(d[2:4]))
	sum += uint32(syscall.IPPROTO_TCP)
	sum += uint32(len(seg))

	for i := 0; i+1 < len(seg); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(seg[i : i+2]))
	}
	if len(seg)%2 == 1 {
		sum += uint32(seg[len(seg)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// nextPort picks a source port nothing else is waiting on. Uniqueness is what
// makes the reply match, so a busy port is skipped rather than reused.
func (e *synEngine) nextPort() uint16 {
	for i := 0; i < 4096; i++ {
		v := atomic.AddUint32(&e.sport, 1)
		p := uint16(32768 + v%28000)

		e.mu.Lock()
		_, busy := e.pending[p]
		e.mu.Unlock()

		if !busy {
			return p
		}
	}
	return uint16(32768 + atomic.AddUint32(&e.sport, 1)%28000)
}

// sourceFor asks the routing table which address reaches this destination,
// without sending a packet. Cached per host.
func (e *synEngine) sourceFor(dst net.IP) net.IP {
	key := dst.String()

	e.srcMu.Lock()
	ip, ok := e.srcFor[key]
	e.srcMu.Unlock()
	if ok {
		return ip
	}

	c, err := net.Dial("udp", net.JoinHostPort(key, "53"))
	var found net.IP
	if err == nil {
		if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
			found = ua.IP.To4()
		}
		c.Close()
	}

	e.srcMu.Lock()
	e.srcFor[key] = found
	e.srcMu.Unlock()
	return found
}

// CheckSYN reports whether SYN scanning can run here (raw sockets need
// root or CAP_NET_RAW), so callers can fail before starting a scan.
func CheckSYN() error {
	_, err := synScanner()
	return err
}
