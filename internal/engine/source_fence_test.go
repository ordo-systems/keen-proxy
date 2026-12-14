package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type fixedPeerConn struct {
	net.Conn
	peer netip.Addr
}

func (c fixedPeerConn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(c.peer, 10000))
}

func TestSourceQuarantineClosesOnlyTargetedTCP(t *testing.T) {
	stale, other := netip.MustParseAddr("198.51.100.35"), netip.MustParseAddr("198.51.100.40")
	var e Engine
	e.TrackBoundSources(map[netip.Addr]struct{}{stale: {}, other: {}})
	type stream struct {
		server  net.Conn
		onClose N.CloseHandlerFunc
	}
	routed := map[netip.Addr]stream{}
	l := gatedListener{
		options: listener.Options{
			Context: t.Context(),
			Logger:  log.NewNOPFactory().Logger(),
			ConnectionHandler: tcpHandlerFunc(func(_ context.Context, conn net.Conn, m adapter.InboundContext, onClose N.CloseHandlerFunc) {
				routed[m.Source.Addr] = stream{conn, onClose}
				t.Cleanup(func() { conn.Close(); onClose(nil) })
			}),
		},
		barrier: &admissionBarrier{},
		fence:   &e.sourceFence,
	}
	connect := func(ip netip.Addr) net.Conn {
		t.Helper()
		server, peer := net.Pipe()
		t.Cleanup(func() { server.Close(); peer.Close() })
		if err := peer.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		l.routeTCP(fixedPeerConn{server, ip}, l.barrier.admitTCP())
		return peer
	}
	assertTransfer := func(ip netip.Addr, peer net.Conn) {
		t.Helper()
		conn := routed[ip].server
		if conn == nil {
			t.Fatal("expected admitted stream")
		}
		wrote := make(chan error, 1)
		go func() { _, err := peer.Write([]byte("ping")); wrote <- err }()
		if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, 4)
		if _, err := io.ReadFull(conn, payload); err != nil || string(payload) != "ping" {
			t.Fatalf("stream payload = %q, err=%v", payload, err)
		}
		if err := <-wrote; err != nil {
			t.Fatal(err)
		}
	}
	stalePeer, otherPeer := connect(stale), connect(other)
	assertTransfer(stale, stalePeer)
	assertTransfer(other, otherPeer)
	if err := e.QuarantineSources(map[netip.Addr]struct{}{stale: {}}); err != nil {
		t.Fatal(err)
	}
	if _, err := stalePeer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("established stale stream remained open: %v", err)
	}
	assertTransfer(other, otherPeer)
	delete(routed, stale)
	if _, err := connect(stale).Read(make([]byte, 1)); !errors.Is(err, io.EOF) || routed[stale].server != nil {
		t.Fatalf("new connection reached the router while quarantined: %v", err)
	}
	e.ClearSourceQuarantine()
	assertTransfer(stale, connect(stale))
	assertTransfer(other, otherPeer)
}

func TestSourceQuarantineDropsDatagramsBeforeExistingNAT(t *testing.T) {
	stale, other := M.ParseSocksaddr("198.51.100.35:10000"), M.ParseSocksaddr("198.51.100.40:10000")
	dst := M.ParseSocksaddr("203.0.113.20:20000")
	var e Engine
	state := newInboundState(false)
	state.sourceFence = &e.sourceFence
	routes := make(chan packetRoute, 2)
	in := &gatedTProxy{ctx: t.Context(), state: state, udpTimeout: time.Minute, logger: log.NewNOPFactory().Logger(), router: packetRouter{routes: routes}}
	in.udpNat = tun.NewUDPNat(tun.UDPNatOptions{Handler: in, Prepare: in.preparePacketConnection, Timeout: in.udpTimeout, MaxSize: 8})
	if err := in.udpNat.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.udpNat.Close() })
	socket := listener.New(listener.Options{})
	connect := func(source M.Socksaddr) packetRoute {
		t.Helper()
		in.deliverPacket(socket, []byte("before"), source, dst)
		select {
		case route := <-routes:
			t.Cleanup(func() { route.conn.Close(); route.onClose(nil) })
			return route
		case <-time.After(time.Second):
			t.Fatal("UDP mapping not established")
			return packetRoute{}
		}
	}
	assertDatagram := func(route packetRoute, want string) {
		t.Helper()
		buffer := buf.NewSize(64)
		defer buffer.Release()
		if err := route.conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if gotDst, err := route.conn.ReadPacket(buffer); err != nil || gotDst != dst || string(buffer.Bytes()) != want {
			t.Fatalf("mapped datagram = %s %q (%v), want %s %q", gotDst, buffer.Bytes(), err, dst, want)
		}
	}
	staleRoute, otherRoute := connect(stale), connect(other)
	assertDatagram(staleRoute, "before")
	assertDatagram(otherRoute, "before")
	if err := e.QuarantineSources(map[netip.Addr]struct{}{stale.Addr: {}}); err != nil {
		t.Fatal(err)
	}
	in.deliverPacket(socket, []byte("blocked"), stale, dst)
	in.deliverPacket(socket, []byte("unaffected"), other, dst)
	assertDatagram(otherRoute, "unaffected")
	e.ClearSourceQuarantine()
	in.deliverPacket(socket, []byte("recovered"), stale, dst)
	// If "blocked" entered the existing mapping during quarantine it is
	// first in this same queue, before the datagram sent after recovery.
	assertDatagram(staleRoute, "recovered")
}

func TestSourceQuarantineDropsLateUDPWriteBack(t *testing.T) {
	var e Engine
	makeWriter := func(network, ip string) (*tproxyPacketWriter, *net.UDPConn) {
		t.Helper()
		listen := &net.UDPAddr{IP: net.ParseIP(ip)}
		sender, err := net.ListenUDP(network, listen)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sender.Close() })
		receiver, err := net.ListenUDP(network, listen)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { receiver.Close() })
		return &tproxyPacketWriter{
			source: receiver.LocalAddr().(*net.UDPAddr).AddrPort(), destination: M.ParseSocksaddr("203.0.113.20:20000"),
			conn: sender, fence: &e.sourceFence,
		}, receiver
	}
	stale, staleSocket := makeWriter("udp4", "127.0.0.1")
	other, otherSocket := makeWriter("udp6", "::1")
	write := func(w *tproxyPacketWriter, payload string) error {
		packet := buf.NewSize(len(payload))
		_, _ = packet.WriteString(payload)
		return w.WritePacket(packet, w.destination)
	}
	assertRead := func(socket *net.UDPConn, want string) {
		t.Helper()
		if err := socket.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		buffer := make([]byte, 32)
		if n, _, err := socket.ReadFromUDP(buffer); err != nil || string(buffer[:n]) != want {
			t.Fatalf("UDP write-back received %q (%v), want %q", buffer[:n], err, want)
		}
	}
	if err := write(stale, "before"); err != nil {
		t.Fatal(err)
	}
	assertRead(staleSocket, "before")
	if err := e.QuarantineSources(map[netip.Addr]struct{}{stale.source.Addr(): {}}); err != nil {
		t.Fatal(err)
	}
	if err := write(stale, "late"); !errors.Is(err, errQuarantinedSource) {
		t.Fatalf("late UDP reply was not rejected by write-back: %v", err)
	}
	if err := write(other, "unaffected"); err != nil {
		t.Fatalf("unaffected UDP reply was rejected: %v", err)
	}
	assertRead(otherSocket, "unaffected")
	e.ClearSourceQuarantine()
	if err := write(stale, "recovered"); err != nil {
		t.Fatalf("UDP reply was rejected after recovery: %v", err)
	}
	assertRead(staleSocket, "recovered")
}

func TestSourceQuarantineDoesNotWaitForStalledUnrelatedUDPWriter(t *testing.T) {
	var e Engine
	victim := netip.MustParseAddr("198.51.100.35")
	destination := M.ParseSocksaddr("203.0.113.20:20000")
	writer := &tproxyPacketWriter{
		source:      netip.MustParseAddrPort("198.51.100.40:10000"),
		destination: destination, fence: &e.sourceFence, closed: true,
	}
	writer.access.Lock()
	started, writeDone := make(chan struct{}), make(chan error, 1)
	go func() {
		close(started)
		writeDone <- writer.WritePacket(buf.NewSize(1), destination)
	}()
	defer func() {
		writer.access.Unlock()
		if err := <-writeDone; !errors.Is(err, net.ErrClosed) {
			t.Errorf("stalled write returned %v, want closed fixture socket", err)
		}
	}()
	<-started
	runtime.Gosched()
	fenced := make(chan error, 1)
	go func() { fenced <- e.QuarantineSources(map[netip.Addr]struct{}{victim: {}}) }()
	select {
	case err := <-fenced:
		if err != nil || !e.SourceQuarantined(victim) {
			t.Fatalf("quarantine did not publish: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("quarantine blocked behind an unrelated UDP writer")
	}
}
