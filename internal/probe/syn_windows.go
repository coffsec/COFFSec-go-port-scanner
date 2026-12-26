//go:build windows

package probe

import (
	"errors"
	"time"

	"ports/internal/model"
)

// SYN scanning hand-builds packets on raw sockets, which Windows does not
// offer the same way. The protocol stays listed so the CLI and portal can
// explain that, instead of the build failing.
var errSYNUnsupported = errors.New("syn scan is not supported on Windows: use tcp")

// CheckSYN reports whether SYN scanning can run here.
func CheckSYN() error { return errSYNUnsupported }

// ProbeSYN is the Windows stub: no packet is sent.
func ProbeSYN(t model.Target, timeout time.Duration) model.Result {
	return model.Result{IP: t.IP, Port: t.Port, Proto: "syn", State: "unsupported"}
}
