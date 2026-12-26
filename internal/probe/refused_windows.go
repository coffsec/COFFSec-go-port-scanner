//go:build windows

package probe

import (
	"errors"
	"syscall"
)

// wsaeconnrefused is WSAECONNREFUSED (10061), which the standard syscall
// package does not name on Windows.
const wsaeconnrefused = syscall.Errno(10061)

// IsRefused reports whether err is a connection refusal — the RST that
// proves a host is up and a port is closed.
func IsRefused(err error) bool { return errors.Is(err, wsaeconnrefused) }
