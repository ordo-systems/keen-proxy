package dnsfront

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestUDPFallbackBlackholedTLSHandshakeClosesSocket(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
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
		t.Fatal("TLS connection was not accepted")
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if n == 0 || err != nil {
		t.Fatalf("no TLS ClientHello received: bytes=%d error=%v", n, err)
	}
	for err == nil {
		_, err = conn.Read(buf)
	}
	if !errors.Is(err, io.EOF) {
		t.Fatalf("accepted socket was not closed within 2s: read error = %v", err)
	}
}
