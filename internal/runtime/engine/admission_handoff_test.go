package engine

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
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

type singleAccept struct {
	conn            net.Conn
	accepting       chan struct{}
	interrupt       chan struct{}
	finishAccept    <-chan struct{}
	stop            <-chan struct{}
	deadlineCleared bool
}

func (l *singleAccept) Accept() (net.Conn, error) {
	if l.conn != nil {
		close(l.accepting)
		select {
		case <-l.stop:
			return nil, net.ErrClosed
		case <-l.finishAccept:
			conn := l.conn
			l.conn = nil
			return conn, nil
		}
	}
	if !l.deadlineCleared {
		return nil, os.ErrDeadlineExceeded
	}
	<-l.stop
	return nil, net.ErrClosed
}

func (l *singleAccept) SetDeadline(deadline time.Time) error {
	if deadline.IsZero() {
		l.deadlineCleared = true
	} else {
		close(l.interrupt)
	}
	return nil
}

func (*singleAccept) Close() error   { return nil }
func (*singleAccept) Addr() net.Addr { return nil }

type tcpHandlerFunc func(context.Context, net.Conn, adapter.InboundContext, N.CloseHandlerFunc)

func (f tcpHandlerFunc) NewConnection(ctx context.Context, conn net.Conn, m adapter.InboundContext, onClose N.CloseHandlerFunc) {
	f(ctx, conn, m, onClose)
}

type stalledTracker struct {
	adapter.ConnectionTracker
	entered chan<- struct{}
	publish <-chan struct{}
	active  bool
}

func (s *stalledTracker) RoutedConnection(_ context.Context, conn net.Conn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	close(s.entered)
	<-s.publish
	s.active = true
	return conn
}

func TestGatedTCPWaitsForHandoffAndTracker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		state := newInboundState(false)
		core := Engine{inbound: state}
		ctx := context.Background()
		trackerEntered, trackerPublish := make(chan struct{}), make(chan struct{})
		stats := &stalledTracker{entered: trackerEntered, publish: trackerPublish}
		tracker := &drainTracker{ConnectionTracker: stats}
		l := &gatedListener{
			options: listener.Options{
				Context: ctx,
				Logger:  log.NewNOPFactory().Logger(),
				ConnectionHandler: tcpHandlerFunc(func(ctx context.Context, conn net.Conn, m adapter.InboundContext, onClose N.CloseHandlerFunc) {
					tracker.RoutedConnection(ctx, conn, m, nil, nil)
				}),
			},
			barrier: state.barrier,
		}
		conn, peer := net.Pipe()
		defer conn.Close()
		defer peer.Close()
		finishAccept := make(chan struct{})
		socket := &singleAccept{conn: conn, accepting: make(chan struct{}), interrupt: make(chan struct{}), finishAccept: finishAccept}
		l.accept = newTCPAcceptLoop(socket)
		socket.stop = l.accept.stop
		state.listeners = []*gatedListener{l}
		queued := make(chan func(), 1)
		go l.loopTCP(func(conn net.Conn, a *admission) {
			queued <- func() { l.routeTCP(conn, a) }
		})
		defer func() {
			close(l.accept.stop)
			<-l.accept.done
		}()
		<-socket.accepting

		checks := 0
		result := make(chan error, 1)
		go func() {
			result <- core.checkRestartGate(ctx, func() bool {
				checks++
				return !stats.active
			})
		}()
		<-socket.interrupt
		synctest.Wait()
		assert.Equal(t, 1, checks, "idle gate ran before the interrupted Accept returned")
		close(finishAccept) // The accept succeeds concurrently with the pause.
		startWorker := <-queued
		synctest.Wait()
		assert.Equal(t, 1, checks, "idle gate ran with TCP still in the accept handoff")
		go startWorker()
		<-trackerEntered
		synctest.Wait()
		assert.Equal(t, 1, checks, "idle gate ran before tracker publication")
		close(trackerPublish)
		assert.ErrorIs(t, <-result, ErrRestartDeferred, "registered TCP flow must defer the swap")
		assert.Equal(t, 2, checks, "registered TCP flow must defer the swap")
		assert.True(t, socket.deadlineCleared, "deferral did not clear the original listener's accept deadline")
	})
}

func TestUnresolvedAdmissionDefersGatedSwap(t *testing.T) {
	for name, want := range map[string]error{"timeout": ErrRestartDeferred, "cancel": context.Canceled} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				state := newInboundState(false)
				core := Engine{inbound: state}
				pending := state.barrier.admitTCP()
				defer pending.release()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				checks := 0
				result := make(chan error, 1)
				go func() {
					result <- core.checkRestartGate(ctx, func() bool { checks++; return true })
				}()
				synctest.Wait()
				if errors.Is(want, context.Canceled) {
					cancel()
				}
				assert.ErrorIs(t, <-result, want, "unresolved admission")
				assert.Equal(t, 1, checks, "unresolved admission")
				assert.False(t, state.held, "unresolved admission: want resumed admission")
				pending.release()
				checks = 0
				assert.NoError(t, core.checkRestartGate(context.Background(), func() bool { checks++; return true }), "a later idle attempt must be allowed")
				assert.Equal(t, 2, checks, "a later idle attempt must be allowed")
			})
		})
	}
}

type udpHandlerFunc func(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc)

func (f udpHandlerFunc) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	f(ctx, conn, source, destination, onClose)
}

type packetRoute struct {
	conn    N.PacketConn
	onClose N.CloseHandlerFunc
}

type packetRouter struct {
	adapter.Router
	routes chan packetRoute
}

func (r packetRouter) RoutePacketConnectionEx(_ context.Context, conn N.PacketConn, _ adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.routes <- packetRoute{conn, onClose}
}

func TestGatedUDPPausePreservesExistingMapping(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		state := newInboundState(false)
		routes := make(chan packetRoute, 2)
		in := &gatedTProxy{ctx: ctx, state: state, udpTimeout: time.Minute, logger: log.NewNOPFactory().Logger(), router: packetRouter{routes: routes}}
		startHandler := make(chan struct{})
		nat := tun.NewUDPNat(tun.UDPNatOptions{
			Handler: udpHandlerFunc(func(ctx context.Context, conn N.PacketConn, src, dst M.Socksaddr, onClose N.CloseHandlerFunc) {
				<-startHandler
				in.NewPacketConnectionEx(ctx, conn, src, dst, onClose)
			}),
			Prepare: in.preparePacketConnection,
			Timeout: in.udpTimeout,
			MaxSize: 8,
		})
		require.NoError(t, nat.Start())
		defer nat.Close()
		socket := listener.New(listener.Options{})
		src, dst := M.ParseSocksaddr("127.0.0.1:10000"), M.ParseSocksaddr("127.0.0.1:20000")
		other := M.ParseSocksaddr("127.0.0.1:10001")
		nat.NewPacket([][]byte{[]byte("before")}, src, dst, socket)
		require.NoError(t, state.pause())
		assert.ErrorIs(t, state.barrier.wait(ctx, 0), ErrRestartDeferred, "new NAT mapping must be counted before its handler starts")
		nat.NewPacket([][]byte{[]byte("during")}, src, dst, socket)
		nat.NewPacket([][]byte{[]byte("denied")}, other, dst, socket)
		close(startHandler)
		route := <-routes
		buffer := buf.NewSize(64)
		defer buffer.Release()
		for _, want := range []string{"before", "during"} {
			buffer.Reset()
			gotDst, err := route.conn.ReadPacket(buffer)
			require.NoError(t, err, "UDP mapping read")
			require.Equal(t, dst, gotDst, "UDP mapping read")
			require.Equal(t, want, string(buffer.Bytes()), "UDP mapping read")
		}
		synctest.Wait()
		assert.Empty(t, routes, "a new UDP mapping started during the pause")
		require.NoError(t, state.resume())
		nat.NewPacket([][]byte{[]byte("resumed")}, other, dst, socket)
		next := <-routes
		route.conn.Close()
		route.onClose(net.ErrClosed)
		route.onClose(net.ErrClosed)
		assert.ErrorIs(t, state.barrier.wait(ctx, 0), ErrRestartDeferred, "closing the first flow must not release another")
		next.conn.Close()
		next.onClose(net.ErrClosed)
		assert.NoError(t, state.barrier.wait(ctx, 0), "failed routes must release admissions")
	})
}

type closingPacketConn struct {
	N.PacketConn
	closed bool
}

func (c *closingPacketConn) Close() error {
	c.closed = true
	return nil
}

func TestUDPHandoffExpiryRejectsLateHandler(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		state := newInboundState(false)
		routes := make(chan packetRoute, 1)
		in := &gatedTProxy{ctx: context.Background(), state: state, udpTimeout: time.Second, logger: log.NewNOPFactory().Logger(), router: packetRouter{routes: routes}}
		var addr M.Socksaddr
		ok, ctx, _, onClose := in.preparePacketConnection(addr, addr, listener.New(listener.Options{}))
		require.True(t, ok, "UDP prepare rejected before pause")
		require.NoError(t, state.pause())
		require.NoError(t, state.barrier.wait(context.Background(), 2*time.Second), "unclaimed NAT handoff should expire")
		conn := &closingPacketConn{}
		in.NewPacketConnectionEx(ctx, conn, addr, addr, onClose)
		assert.True(t, conn.closed, "expired UDP handoff must close without routing")
		assert.Empty(t, routes, "expired UDP handoff must close without routing")
	})
}
