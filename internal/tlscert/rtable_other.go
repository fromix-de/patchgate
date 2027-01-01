//go:build !openbsd

package tlscert

import "syscall"

// setRtable does nothing: only OpenBSD has routing tables per process.
func setRtable(syscall.RawConn, int) error { return nil }
