package main

import (
	"log/slog"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// Accepted sockets inherit the timeout, including those used for TLS and HTTP/2.
func panelListenConfig(log *slog.Logger) net.ListenConfig {
	return net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
		var optionErr error
		if err := conn.Control(func(fd uintptr) {
			// Close unresponsive peers even if writes still fit in the kernel buffer.
			optionErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, 30_000)
		}); err != nil {
			return err
		}
		if optionErr != nil {
			log.Warn("panel TCP user timeout unavailable; using system TCP timeout", "err", optionErr)
		}
		return nil
	}}
}
