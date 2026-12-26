package target

import (
	"fmt"
	"strconv"
	"strings"
)

// ParsePorts turns a port spec — "22,80,443", "1-1024", or a mix — into
// the list of ports to probe.
func ParsePorts(spec string) ([]int, error) {
	var out []int
	for _, part := range strings.Split(spec, ",") {
		if lo, hi, ok := strings.Cut(strings.TrimSpace(part), "-"); ok {
			a, err1 := strconv.Atoi(lo)
			b, err2 := strconv.Atoi(hi)
			if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
				return nil, fmt.Errorf("bad range %q", part)
			}
			for p := a; p <= b; p++ {
				out = append(out, p)
			}
			continue
		}
		p, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("bad port %q", part)
		}
		out = append(out, p)
	}
	return out, nil
}
