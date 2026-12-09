package dnsfront

import (
	"errors"
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func boundDNSListenConfig(device string, expectedIndex int, mark uint32) (net.ListenConfig, error) {
	return net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var sockErr error
		if err := raw.Control(func(fd uintptr) {
			if err := unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, device); err != nil {
				sockErr = fmt.Errorf("SO_BINDTODEVICE %q: %w", device, err)
				return
			}
			if expectedIndex != 0 {
				if err := verifyBoundIndex(int(fd), device, expectedIndex); err != nil {
					sockErr = err
					return
				}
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

// Verify the actual socket binding, not another lookup of the configured name.
// Older router kernels can report only the bound name.
func verifyBoundIndex(fd int, device string, expected int) error {
	index, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX)
	if errors.Is(err, unix.ENOPROTOOPT) {
		var bound string
		bound, err = unix.GetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
		if err == nil && bound == device {
			iface, lookupErr := net.InterfaceByName(bound)
			err = lookupErr
			if err == nil {
				index = iface.Index
			}
		}
	}
	if err != nil {
		return fmt.Errorf("verify DNS socket binding to %q: %w", device, err)
	}
	if index != expected {
		return fmt.Errorf("DNS listener device %q changed since the LAN snapshot", device)
	}
	return nil
}
