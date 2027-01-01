package tlscert

import "syscall"

// setRtable moves a new socket into a routing table.
func setRtable(c syscall.RawConn, rtable int) error {
	var failed error
	if err := c.Control(func(fd uintptr) {
		failed = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RTABLE, rtable)
	}); err != nil {
		return err
	}
	return failed
}
