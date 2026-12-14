package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/testutil"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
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
	if err != nil {
		t.Fatalf("probe listener at %s: %v", addr, err)
	}
	probe.Close()
	return false
}

func TestTCPRedirectRangeBindsAndClosesEveryPort(t *testing.T) {
	base, sockets := testutil.ReserveTCPRange(t, 33)
	testutil.CloseTCPRange(sockets[:32])
	e := &Engine{}
	t.Cleanup(func() { e.Close() })
	if _, err := e.Apply(redirectConfig(base, "")); err != nil {
		t.Fatal(err)
	}
	for port := base; port <= base+31; port++ {
		if !tcpBound(t, port) {
			t.Errorf("redirect port %d is not bound", port)
		}
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	requireTCPRangeUnbound(t, base, base+31)
}

func TestTCPRedirectRangeRejectsOccupiedPortAndReleasesOthers(t *testing.T) {
	for _, mode := range []string{"startup", "replacement"} {
		t.Run(mode, func(t *testing.T) {
			e := &Engine{}
			t.Cleanup(func() { e.Close() })
			if mode == "replacement" {
				if _, err := e.Apply(redirectConfig(freePort(t), "")); err != nil {
					t.Fatal(err)
				}
			}
			base, sockets := testutil.ReserveTCPRange(t, 32)
			occupied := base + 31
			testutil.CloseTCPRange(sockets[:31])
			restarted, err := e.Apply(redirectConfig(base, ""))
			var bindErr *TCPListenerStartError
			if restarted || !errors.As(err, &bindErr) || bindErr.Port != uint16(occupied) || !errors.Is(err, syscall.EADDRINUSE) {
				t.Fatalf("occupied TCP port %d: restarted=%t, want address-in-use bind error, got %v", occupied, restarted, err)
			}
			if e.Generation() != (Generation{}) {
				t.Fatal("published a generation after incomplete TCP binding")
			}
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
	if err != nil {
		t.Fatal(err)
	}
	listeners := in.(*gatedRedirect).listeners[:4]
	for _, l := range listeners {
		t.Cleanup(func() { l.close() })
	}
	if err := startListeners(listeners[:1]); err != nil {
		t.Fatal(err)
	}
	// Force a real close error on a staged socket without starting its accept loop.
	if err := listeners[1].bindTCP(); err != nil {
		t.Fatal(err)
	}
	if err := listeners[1].accept.socket.Close(); err != nil {
		t.Fatal(err)
	}

	err = startListeners(listeners)
	var bindErr *TCPListenerStartError
	if !errors.As(err, &bindErr) || bindErr.Port != uint16(base+3) || !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("want actionable bind error for port %d, got %v", base+3, err)
	}
	if !errors.Is(err, net.ErrClosed) || !strings.Contains(err.Error(), fmt.Sprintf("close TCP interception listener on port %d", base+1)) {
		t.Errorf("want close error and port context alongside bind error, got %v", err)
	}
	if !tcpBound(t, base) {
		t.Error("rollback closed the previously running listener")
	}
	requireTCPRangeUnbound(t, base+2, base+2)
}

func requireTCPRangeUnbound(t *testing.T, first, last int) {
	t.Helper()
	for port := first; port <= last; port++ {
		if tcpBound(t, port) {
			t.Errorf("redirect port %d is still bound", port)
		}
	}
}

// Parking Accept leaves the socket bound until the replacement takes over.
// The OS can complete handshakes without handing traffic to the old core.
func TestGatedSwapKeepsTCPBoundDuringFinalCheck(t *testing.T) {
	port := freePort(t)
	e := &Engine{}
	if _, err := e.Apply(redirectConfig(port, "")); err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if !tcpBound(t, port+31) {
		t.Fatal("initial inbound did not bind the end of its redirect range")
	}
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
	if err != nil {
		t.Fatal(err)
	}
	if !restarted {
		t.Fatal("changed configuration must restart the core")
	}
	if checks != 2 || !boundDuringFinalCheck {
		t.Errorf("TCP socket must remain bound through the final idle check, got %d checks", checks)
	}
	if !tcpBound(t, port+31) {
		t.Error("replacement inbound did not bind the end of its redirect range")
	}
}

// When the final check finds live traffic, the swap defers and the old core
// resumes admission instead of staying deaf.
func TestGatedSwapDeferralResumesAdmission(t *testing.T) {
	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port+31)
	e := &Engine{}
	if _, err := e.Apply(redirectConfig(port, "")); err != nil {
		t.Fatal(err)
	}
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
	_, err := e.ApplyCtx(WithRestartGate(context.Background(), gate), redirectConfig(port, `,"dns":{"servers":[{"type":"local","tag":"d"}]}`))
	if queued != nil {
		defer queued.Close()
	}
	if !errors.Is(err, ErrRestartDeferred) {
		t.Fatalf("want ErrRestartDeferred, got %v", err)
	}
	if calls != 2 || dialErr != nil {
		t.Fatalf("client could not queue on the paused TCP socket: %v (%d checks)", dialErr, calls)
	}
	if e.inbound.listeners[31].tcp != socket {
		t.Fatal("deferral replaced the TCP listener instead of resuming it")
	}
	if err := queued.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var response [1]byte
	if _, err := queued.Read(response[:]); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("queued client did not reach the old core's reject route: %v", err)
	}
}

func TestGatedSwapAbortedDuringPreparationResumesAdmission(t *testing.T) {
	for _, name := range []string{"publication failure", "cancellation"} {
		t.Run(name, func(t *testing.T) {
			port := freePort(t)
			addr := fmt.Sprintf("127.0.0.1:%d", port)
			e := &Engine{}
			t.Cleanup(func() { e.Close() })
			if _, err := e.Apply(redirectConfig(port, "")); err != nil {
				t.Fatal(err)
			}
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
			if restarted || !errors.Is(err, wantErr) || errors.Is(err, ErrRestartDeferred) || oldCore.Err() != nil {
				t.Fatalf("aborted preparation replaced the core: restarted=%t error=%v", restarted, err)
			}
			if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			var response [1]byte
			if _, err := client.Read(response[:]); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("queued connection did not reach the original core's reject route: %v", err)
			}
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
				if _, err := e.Apply(redirectConfig(port, "")); err != nil {
					t.Fatal(err)
				}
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
			if restarted || !errors.Is(err, refuse) || e.Generation() != (Generation{}) || tcpBound(t, port) || tcpBound(t, port+31) {
				t.Fatalf("rejected hook installed the core: restarted=%v, error=%v", restarted, err)
			}
			if !hookRan || boundDuringHook {
				t.Fatalf("binding must wait for the hook, ran = %v, bound = %v", hookRan, boundDuringHook)
			}
			hookRan = false
			accept := func(sel func(string, string) bool) error { _ = hook(sel); return nil }
			if _, err := e.ApplyCtx(WithPostStartHook(context.Background(), accept), newConfig); err != nil {
				t.Fatal(err)
			}
			if !hookRan || boundDuringHook {
				t.Fatalf("binding must wait for the hook, ran = %v, bound = %v", hookRan, boundDuringHook)
			}
			if !tcpBound(t, port+31) {
				t.Error("replacement inbound did not bind after the hook")
			}
		})
	}
}
