package dnsfront

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestUDPFallbackBlackholedTLSHandshakeClosesSocket(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	traffic := new(fallbackTraffic)
	cfg := udpFallbackFixture(t, traffic, func(stage string, q *dns.Msg) *dns.Msg {
		if stage == "direct" {
			return makeAReply(q, "192.0.2.22")
		}
		return nil
	}, func(q *dns.Msg) *dns.Msg { return makeAReply(q, "192.0.2.33") })
	cfg.Timeout = 5 * time.Second
	cfg.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
	}
	s := New(cfg)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	resolved := make(chan *dns.Msg, 1)
	go func() { resolved <- s.Resolve(ctx, fallbackQuestion("blackhole")) }()
	defer func() {
		cancel()
		<-resolved
		s.CloseIdle()
	}()

	var conn net.Conn
	select {
	case conn = <-accepted:
	case <-time.After(2 * time.Second):
		require.Fail(t, "TLS connection was not accepted")
	}
	defer conn.Close()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	require.NoError(t, err, "no TLS ClientHello received: bytes=%d", n)
	require.NotZero(t, n, "no TLS ClientHello received")
	for err == nil {
		_, err = conn.Read(buf)
	}
	require.ErrorIs(t, err, io.EOF, "accepted socket was not closed within 2s")
}
