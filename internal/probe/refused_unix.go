//go:build !windows

package probe

import (
	"errors"
	"syscall"
)

// IsRefused reports whether err is a connection refusal — the RST that
// proves a host is up and a port is closed.
func IsRefused(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }
