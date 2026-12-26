package target

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// ParseTargets takes a list: newlines, commas, spaces or semicolons, and
// expands every CIDR in it. Duplicates are dropped, so a list built by hand
// does not scan the same address twice.
func ParseTargets(spec string) ([]string, error) {
	fields := strings.FieldsFunc(spec, func(r rune) bool {
		switch r {
		case ',', ';', ' ', '\t', '\n', '\r':
			return true
		}
		return false
	})

	seen := make(map[string]bool, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		hosts, err := ParseHosts(f)
		if err != nil {
			return nil, err
		}
		for _, h := range hosts {
			if seen[h] {
				continue
			}
			seen[h] = true
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no targets: give an IP, a hostname or a CIDR")
	}
	return out, nil
}

// ParseHosts turns one IP, hostname or CIDR into addresses. /12 is the widest
// block accepted: a million addresses is already a long afternoon.
func ParseHosts(spec string) ([]string, error) {
	if !strings.Contains(spec, "/") {
		ip, err := net.ResolveIPAddr("ip", spec)
		if err != nil {
			return nil, err
		}
		return []string{ip.String()}, nil
	}

	_, network, err := net.ParseCIDR(spec)
	if err != nil {
		return nil, err
	}

	ones, bits := network.Mask.Size()
	if bits-ones > 20 {
		return nil, fmt.Errorf("refusing %s: more than 1,048,576 addresses, split it into /12s", spec)
	}

	size := bits - ones
	if size > 16 {
		size = 16
	}
	hosts := make([]string, 0, 1<<size)
	for ip := append(net.IP(nil), network.IP...); network.Contains(ip); incIP(ip) {
		hosts = append(hosts, ip.String())
	}

	// the first and last address of an IPv4 block are the network and broadcast
	if bits == 32 && ones < 31 && len(hosts) > 2 {
		hosts = hosts[1 : len(hosts)-1]
	}
	return hosts, nil
}

func incIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			return
		}
	}
}
