package main

import (
	"context"
	"log/slog"
	"net"
	"sync"

	"golang.org/x/sys/unix"
)

// Listen on regular TCP: Linux MPTCP does not consistently support this option.
func listenPanel(ctx context.Context, address string, log *slog.Logger) (net.Listener, error) {
	var cfg net.ListenConfig
	cfg.SetMultipathTCP(false)
	ln, err := cfg.Listen(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	return &panelTCPListener{TCPListener: ln.(*net.TCPListener), log: log}, nil
}

type panelTCPListener struct {
	*net.TCPListener
	log  *slog.Logger
	warn sync.Once
}

func (l *panelTCPListener) Accept() (net.Conn, error) {
	conn, err := l.AcceptTCP()
	if err != nil {
		return nil, err
	}
	if err := setPanelTCPUserTimeout(conn); err != nil {
		l.warn.Do(func() {
			l.log.Warn("panel TCP user timeout unavailable; using system TCP timeout", "err", err)
		})
	}
	return conn, nil
}

// Set the timeout on each accepted socket before HTTP or TLS owns it.
func setPanelTCPUserTimeout(conn *net.TCPConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var optionErr error
	if err := raw.Control(func(fd uintptr) {
		optionErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, 30_000)
	}); err != nil {
		return err
	}
	return optionErr
}
