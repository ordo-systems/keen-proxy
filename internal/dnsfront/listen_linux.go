package dnsfront

import (
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func boundDNSListenConfig(device string, mark uint32) (net.ListenConfig, error) {
	return net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var sockErr error
		if err := raw.Control(func(fd uintptr) {
			if err := unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, device); err != nil {
				sockErr = fmt.Errorf("SO_BINDTODEVICE %q: %w", device, err)
				return
			}
			if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark)); err != nil {
				sockErr = fmt.Errorf("SO_MARK %#x: %w", mark, err)
			}
		}); err != nil {
			return err
		}
		return sockErr
	}}, nil
}
