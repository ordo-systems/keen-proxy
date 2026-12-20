package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/testutil"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func freePort(t *testing.T) int {
	t.Helper()
	port, sockets := testutil.ReserveTCPRange(t, 32)
	testutil.CloseTCPRange(sockets)
	return port
}

func redirectConfig(port int, extra string) []byte {
	return []byte(fmt.Sprintf(`{
		"log":{"disabled":true},
		"inbounds":[{"type":"redirect","tag":"tcp-in","listen":"0.0.0.0","listen_port":%d}],
		"outbounds":[{"type":"direct","tag":"direct"}],
		"route":{"rules":[{"action":"reject"}],"final":"direct"}%s
	}`, port, extra))
}

// An immediate routing rejection can reset a probe during Dial. Observe socket
// ownership here; the queued-client tests separately verify actual acceptance.
func tcpBound(t *testing.T, port int) bool {
	t.Helper()
	addr := fmt.Sprintf("0.0.0.0:%d", port)
	probe, err := net.Listen("tcp4", addr)
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	require.NoError(t, err, "probe listener at %s", addr)
	probe.Close()
	return false
}

func TestTCPRedirectRangeBindsAndClosesEveryPort(t *testing.T) {
	base, sockets := testutil.ReserveTCPRange(t, 33)
	testutil.CloseTCPRange(sockets[:32])
	e := &Engine{}
	t.Cleanup(func() { e.Close() })
	_, err := e.Apply(redirectConfig(base, ""))
	require.NoError(t, err)
	for port := base; port <= base+31; port++ {
		assert.True(t, tcpBound(t, port), "redirect port %d is not bound", port)
	}
	require.NoError(t, e.Close())
	requireTCPRangeUnbound(t, base, base+31)
}

func TestTCPRedirectRangeRejectsOccupiedPortAndReleasesOthers(t *testing.T) {
	for _, mode := range []string{"startup", "replacement"} {
		t.Run(mode, func(t *testing.T) {
			e := &Engine{}
			t.Cleanup(func() { e.Close() })
			if mode == "replacement" {
				_, err := e.Apply(redirectConfig(freePort(t), ""))
				require.NoError(t, err)
			}
			base, sockets := testutil.ReserveTCPRange(t, 32)
			occupied := base + 31
			testutil.CloseTCPRange(sockets[:31])
			restarted, err := e.Apply(redirectConfig(base, ""))
			var bindErr *TCPListenerStartError
			require.False(t, restarted, "occupied TCP port %d", occupied)
			require.ErrorAs(t, err, &bindErr, "occupied TCP port %d", occupied)
			require.Equal(t, uint16(occupied), bindErr.Port, "occupied TCP port %d", occupied)
			require.ErrorIs(t, err, syscall.EADDRINUSE, "occupied TCP port %d", occupied)
			require.True(t, e.Generation() == (Generation{}), "published a generation after incomplete TCP binding")
			requireTCPRangeUnbound(t, base, occupied-1)
		})
	}
}

func TestTCPRedirectRangeBindRollbackReportsCloseErrors(t *testing.T) {
	base, sockets := testutil.ReserveTCPRange(t, 4)
	testutil.CloseTCPRange(sockets[:3])
	addr := badoption.Addr(netip.IPv4Unspecified())
	in, err := newGatedRedirect(t.Context(), nil, log.NewNOPFactory().Logger(), "tcp-in", option.RedirectInboundOptions{
		ListenOptions: option.ListenOptions{Listen: &addr, ListenPort: uint16(base)},
	})
	require.NoError(t, err)
	listeners := in.(*gatedRedirect).listeners[:4]
	for _, l := range listeners {
		t.Cleanup(func() { l.close() })
	}
	require.NoError(t, startListeners(listeners[:1]))
	// Force a real close error on a staged socket without starting its accept loop.
	require.NoError(t, listeners[1].bindTCP())
	require.NoError(t, listeners[1].accept.socket.Close())

	err = startListeners(listeners)
	var bindErr *TCPListenerStartError
	require.ErrorAs(t, err, &bindErr, "want actionable bind error for port %d", base+3)
	require.Equal(t, uint16(base+3), bindErr.Port, "want actionable bind error for port %d", base+3)
	require.ErrorIs(t, err, syscall.EADDRINUSE, "want actionable bind error for port %d", base+3)
	assert.ErrorIs(t, err, net.ErrClosed, "want close error alongside bind error")
	assert.ErrorContains(t, err, fmt.Sprintf("close TCP interception listener on port %d", base+1), "want port context alongside bind error")
	assert.True(t, tcpBound(t, base), "rollback closed the previously running listener")
	requireTCPRangeUnbound(t, base+2, base+2)
}

func requireTCPRangeUnbound(t *testing.T, first, last int) {
	t.Helper()
	for port := first; port <= last; port++ {
		assert.False(t, tcpBound(t, port), "redirect port %d is still bound", port)
	}
}

// Parking Accept leaves the socket bound until the replacement takes over.
// The OS can complete handshakes without handing traffic to the old core.
func TestGatedSwapKeepsTCPBoundDuringFinalCheck(t *testing.T) {
	port := freePort(t)
	e := &Engine{}
	_, err := e.Apply(redirectConfig(port, ""))
	require.NoError(t, err)
	defer e.Close()
	require.True(t, tcpBound(t, port+31), "initial inbound did not bind the end of its redirect range")
	checks := 0
	var boundDuringFinalCheck bool
	gate := func() bool {
		checks++
		if checks == 2 {
			boundDuringFinalCheck = tcpBound(t, port+31)
		}
		return true
	}
	restarted, err := e.ApplyCtx(WithRestartGate(context.Background(), gate), redirectConfig(port, `,"dns":{"servers":[{"type":"local","tag":"d"}]}`))
	require.NoError(t, err)
	require.True(t, restarted, "changed configuration must restart the core")
	assert.Equal(t, 2, checks, "TCP socket must remain bound through the final idle check")
	assert.True(t, boundDuringFinalCheck, "TCP socket must remain bound through the final idle check")
	assert.True(t, tcpBound(t, port+31), "replacement inbound did not bind the end of its redirect range")
}

// When the final check finds live traffic, the swap defers and the old core
// resumes admission instead of staying deaf.
func TestGatedSwapDeferralResumesAdmission(t *testing.T) {
	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port+31)
	e := &Engine{}
	_, err := e.Apply(redirectConfig(port, ""))
	require.NoError(t, err)
	defer e.Close()
	socket := e.inbound.listeners[31].tcp
	calls := 0
	var queued net.Conn
	var dialErr error
	gate := func() bool {
		calls++
		if calls == 1 {
			return true // idle snapshot passes; the swap proceeds to the pause
		}
		queued, dialErr = net.DialTimeout("tcp", addr, 500*time.Millisecond)
		return false // live traffic appeared; defer
	}
	_, err = e.ApplyCtx(WithRestartGate(context.Background(), gate), redirectConfig(port, `,"dns":{"servers":[{"type":"local","tag":"d"}]}`))
	if queued != nil {
		defer queued.Close()
	}
	require.ErrorIs(t, err, ErrRestartDeferred)
	require.Equal(t, 2, calls, "client could not queue on the paused TCP socket")
	require.NoError(t, dialErr, "client could not queue on the paused TCP socket")
	require.Same(t, socket, e.inbound.listeners[31].tcp, "deferral replaced the TCP listener instead of resuming it")
	require.NoError(t, queued.SetReadDeadline(time.Now().Add(time.Second)))
	var response [1]byte
	_, err = queued.Read(response[:])
	assert.Error(t, err, "queued client did not reach the old core's reject route")
	assert.NotErrorIs(t, err, os.ErrDeadlineExceeded, "queued client did not reach the old core's reject route")
}

func TestGatedSwapAbortedDuringPreparationResumesAdmission(t *testing.T) {
	for _, name := range []string{"publication failure", "cancellation"} {
		t.Run(name, func(t *testing.T) {
			port := freePort(t)
			addr := fmt.Sprintf("127.0.0.1:%d", port)
			e := &Engine{}
			t.Cleanup(func() { e.Close() })
			_, err := e.Apply(redirectConfig(port, ""))
			require.NoError(t, err)
			_, oldCore, _ := e.Outbound("direct")
			wantErr := errors.New("publish failed")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if name == "cancellation" {
				wantErr = context.Canceled
			}
			var client net.Conn
			changed := redirectConfig(port, `,"dns":{"servers":[{"type":"local","tag":"d"}]}`)
			restarted, err := e.ApplyPrepared(WithRestartGate(ctx, func() bool { return true }), changed, func() error {
				// Queue a TCP connection on the same socket while Accept is parked.
				var err error
				client, err = net.DialTimeout("tcp", addr, time.Second)
				if err != nil {
					return err
				}
				if name == "cancellation" {
					cancel()
					return nil
				}
				return wantErr
			})
			if client != nil {
				defer client.Close()
			}
			require.False(t, restarted, "aborted preparation replaced the core")
			require.ErrorIs(t, err, wantErr, "aborted preparation replaced the core")
			require.NotErrorIs(t, err, ErrRestartDeferred, "aborted preparation replaced the core")
			require.NoError(t, oldCore.Err(), "aborted preparation replaced the core")
			require.NoError(t, client.SetReadDeadline(time.Now().Add(time.Second)))
			var response [1]byte
			_, err = client.Read(response[:])
			require.Error(t, err, "queued connection did not reach the original core's reject route")
			require.NotErrorIs(t, err, os.ErrDeadlineExceeded, "queued connection did not reach the original core's reject route")
		})
	}
}

// A hook must seed selections before either a replacement or a restored core
// (whose predecessor failed and left the engine empty) admits traffic.
func TestPostStartHookRunsBeforeAdmission(t *testing.T) {
	for _, running := range []bool{false, true} {
		name := "empty engine"
		if running {
			name = "replacement"
		}
		t.Run(name, func(t *testing.T) {
			port := freePort(t)
			e := &Engine{}
			defer e.Close()
			if running {
				_, err := e.Apply(redirectConfig(port, ""))
				require.NoError(t, err)
			}
			hookRan := false
			var boundDuringHook bool
			refuse := errors.New("selector unavailable")
			hook := func(func(string, string) bool) error {
				hookRan = true
				boundDuringHook = tcpBound(t, port) || tcpBound(t, port+31)
				return refuse
			}
			newConfig := redirectConfig(port, `,"dns":{"servers":[{"type":"local","tag":"d"}]}`)
			restarted, err := e.ApplyCtx(WithPostStartHook(context.Background(), hook), newConfig)
			require.False(t, restarted, "rejected hook installed the core")
			require.ErrorIs(t, err, refuse, "rejected hook installed the core")
			require.True(t, e.Generation() == (Generation{}), "rejected hook installed the core")
			require.False(t, tcpBound(t, port), "rejected hook installed the core")
			require.False(t, tcpBound(t, port+31), "rejected hook installed the core")
			require.True(t, hookRan, "binding must wait for the hook")
			require.False(t, boundDuringHook, "binding must wait for the hook")
			hookRan = false
			accept := func(sel func(string, string) bool) error { _ = hook(sel); return nil }
			_, err = e.ApplyCtx(WithPostStartHook(context.Background(), accept), newConfig)
			require.NoError(t, err)
			require.True(t, hookRan, "binding must wait for the hook")
			require.False(t, boundDuringHook, "binding must wait for the hook")
			assert.True(t, tcpBound(t, port+31), "replacement inbound did not bind after the hook")
		})
	}
}
