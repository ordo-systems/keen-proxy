package engine

import (
	"context"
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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
		require.NoError(t, peer.SetDeadline(time.Now().Add(time.Second)))
		l.routeTCP(fixedPeerConn{server, ip}, l.barrier.admitTCP())
		return peer
	}
	assertTransfer := func(ip netip.Addr, peer net.Conn) {
		t.Helper()
		conn := routed[ip].server
		require.NotNil(t, conn, "expected admitted stream")
		wrote := make(chan error, 1)
		go func() { _, err := peer.Write([]byte("ping")); wrote <- err }()
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
		payload := make([]byte, 4)
		_, err := io.ReadFull(conn, payload)
		require.NoError(t, err, "stream payload")
		require.Equal(t, "ping", string(payload), "stream payload")
		require.NoError(t, <-wrote)
	}
	stalePeer, otherPeer := connect(stale), connect(other)
	assertTransfer(stale, stalePeer)
	assertTransfer(other, otherPeer)
	require.NoError(t, e.QuarantineSources(map[netip.Addr]struct{}{stale: {}}))
	_, err := stalePeer.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "established stale stream remained open")
	assertTransfer(other, otherPeer)
	delete(routed, stale)
	_, err = connect(stale).Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "new connection reached the router while quarantined")
	require.Nil(t, routed[stale].server, "new connection reached the router while quarantined")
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
	require.NoError(t, in.udpNat.Start())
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
			require.FailNow(t, "UDP mapping not established")
			return packetRoute{}
		}
	}
	assertDatagram := func(route packetRoute, want string) {
		t.Helper()
		buffer := buf.NewSize(64)
		defer buffer.Release()
		require.NoError(t, route.conn.SetReadDeadline(time.Now().Add(time.Second)))
		gotDst, err := route.conn.ReadPacket(buffer)
		require.NoError(t, err, "mapped datagram")
		require.Equal(t, dst, gotDst, "mapped datagram")
		require.Equal(t, want, string(buffer.Bytes()), "mapped datagram")
	}
	staleRoute, otherRoute := connect(stale), connect(other)
	assertDatagram(staleRoute, "before")
	assertDatagram(otherRoute, "before")
	require.NoError(t, e.QuarantineSources(map[netip.Addr]struct{}{stale.Addr: {}}))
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
		require.NoError(t, err)
		t.Cleanup(func() { sender.Close() })
		receiver, err := net.ListenUDP(network, listen)
		require.NoError(t, err)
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
		require.NoError(t, socket.SetReadDeadline(time.Now().Add(time.Second)))
		buffer := make([]byte, 32)
		n, _, err := socket.ReadFromUDP(buffer)
		require.NoError(t, err, "UDP write-back")
		require.Equal(t, want, string(buffer[:n]), "UDP write-back")
	}
	require.NoError(t, write(stale, "before"))
	assertRead(staleSocket, "before")
	require.NoError(t, e.QuarantineSources(map[netip.Addr]struct{}{stale.source.Addr(): {}}))
	require.ErrorIs(t, write(stale, "late"), errQuarantinedSource, "late UDP reply was not rejected by write-back")
	require.NoError(t, write(other, "unaffected"), "unaffected UDP reply was rejected")
	assertRead(otherSocket, "unaffected")
	e.ClearSourceQuarantine()
	require.NoError(t, write(stale, "recovered"), "UDP reply was rejected after recovery")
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
		assert.ErrorIs(t, <-writeDone, net.ErrClosed, "stalled write want closed fixture socket")
	}()
	<-started
	runtime.Gosched()
	fenced := make(chan error, 1)
	go func() { fenced <- e.QuarantineSources(map[netip.Addr]struct{}{victim: {}}) }()
	select {
	case err := <-fenced:
		require.NoError(t, err, "quarantine did not publish")
		require.True(t, e.SourceQuarantined(victim), "quarantine did not publish")
	case <-time.After(time.Second):
		require.FailNow(t, "quarantine blocked behind an unrelated UDP writer")
	}
}
