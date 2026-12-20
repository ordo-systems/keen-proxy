package main

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestPanelListenerTCPUserTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	ln, err := listenPanel(ctx, "127.0.0.1:0", slog.Default())
	require.NoError(t, err)
	defer ln.Close()
	var dialer net.Dialer
	peer, err := dialer.DialContext(ctx, "tcp", ln.Addr().String())
	require.NoError(t, err)
	defer peer.Close()
	conn, err := ln.Accept()
	require.NoError(t, err)
	defer conn.Close()
	raw, err := conn.(*net.TCPConn).SyscallConn()
	require.NoError(t, err)
	var ms int
	var optionErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		ms, optionErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT)
	}))
	require.NoError(t, optionErr, "accepted socket TCP_USER_TIMEOUT")
	require.Equal(t, 30_000, ms, "accepted socket TCP_USER_TIMEOUT")
}
