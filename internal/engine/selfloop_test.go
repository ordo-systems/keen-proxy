package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestTCPRedirectRangeSelfLoop(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	in, err := newGatedRedirect(t.Context(), nil, logger, "tcp-in", option.RedirectInboundOptions{
		ListenOptions: option.ListenOptions{ListenPort: 7901},
	})
	if err != nil {
		t.Fatal(err)
	}
	g := in.(*gatedRedirect)
	snapshot, err := newLocalDeliverySnapshot([]netip.Prefix{netip.MustParsePrefix("203.0.113.77/32")})
	if err != nil {
		t.Fatal(err)
	}
	g.local = newLocalDeliveryTracker(logger, func() (*localDeliverySnapshot, error) { return snapshot, nil }, nil)
	g.local.Start()
	t.Cleanup(func() { g.local.Close() })

	listener := &net.TCPAddr{IP: net.IPv4(192, 168, 77, 1), Port: 7901}
	tests := []struct {
		name     string
		original string
		want     bool
	}{
		{"redirected remote", "198.51.100.2:443", false},
		{"redirected remote on the listener port", "198.51.100.2:7901", false},
		{"router address on another port", "192.168.77.1:80", false},
		{"direct connection to the listener", "192.168.77.1:7901", true},
		{"IPv4-mapped direct connection", "[::ffff:192.168.77.1]:7901", true},
		{"local route on another range port", "203.0.113.77:7902", true},
		{"mapped local route on the last range port", "[::ffff:203.0.113.77]:7932", true},
		{"local route below the range", "203.0.113.77:7900", false},
		{"local route above the range", "203.0.113.77:7933", false},
		{"remote route on the last range port", "198.51.100.2:7932", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := g.targetsListener(netip.MustParseAddrPort(tt.original), listener); got != tt.want {
				t.Errorf("targetsListener(%s, %s) = %v, want %v", tt.original, listener, got, tt.want)
			}
		})
	}
}

func TestTProxySelfLoop(t *testing.T) {
	router := netip.MustParseAddr("192.168.77.1")
	local := func(addr netip.Addr) bool { return addr == router }
	tests := []struct {
		name        string
		destination string
		want        bool
	}{
		{"remote destination", "198.51.100.2:443", false},
		{"remote destination on the listener port", "198.51.100.2:7902", false},
		{"router address on another port", "192.168.77.1:53", false},
		{"router address on the listener port", "192.168.77.1:7902", true},
		{"IPv4-mapped router address", "[::ffff:192.168.77.1]:7902", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := localListenerTarget(netip.MustParseAddrPort(tt.destination), 7902, local); got != tt.want {
				t.Errorf("localListenerTarget(%s) = %v, want %v", tt.destination, got, tt.want)
			}
		})
	}
}

func TestSnapshotFromInterfaceAddrs(t *testing.T) {
	assigned := []net.Addr{
		&net.IPNet{IP: net.IPv4(192, 168, 77, 1), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.IPv4(198, 51, 100, 1), Mask: net.CIDRMask(31, 32)},
		&net.IPNet{IP: net.ParseIP("2001:db8::1"), Mask: net.CIDRMask(64, 128)},
		&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)},
	}
	snap, err := snapshotFromInterfaceAddrs(assigned)
	if err != nil {
		t.Fatalf("snapshotFromInterfaceAddrs: %v", err)
	}
	tests := []struct {
		addr string
		want bool
	}{
		{"192.168.77.1", true},
		{"::ffff:192.168.77.1", true},
		{"2001:db8::1", true},
		{"fe80::1%eth0", true},
		{"127.0.0.2", true},
		{"::1", true},
		{"0.0.0.0", true},
		{"::", true},
		{"255.255.255.255", true},
		{"192.168.77.255", true},
		{"224.0.0.1", true},
		{"239.255.255.250", true},
		{"::ffff:224.0.0.1", true},
		{"ff02::1", true},
		{"ff05::1:3", true},
		{"192.168.77.10", false},
		{"198.51.100.0", false}, // the /31 peer, not a broadcast address
		{"198.51.100.2", false},
		{"2001:db8::2", false},
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			if got := snap.receives(netip.MustParseAddr(tt.addr)); got != tt.want {
				t.Errorf("receives(%s) = %v, want %v", tt.addr, got, tt.want)
			}
		})
	}
}

func TestLocalDeliveryTrackerUpdatesOnChange(t *testing.T) {
	initial, err := newLocalDeliverySnapshot([]netip.Prefix{
		netip.MustParsePrefix("192.168.77.1/32"),
	})
	if err != nil {
		t.Fatal(err)
	}
	updated, err := newLocalDeliverySnapshot([]netip.Prefix{
		netip.MustParsePrefix("192.168.77.1/32"),
		netip.MustParsePrefix("203.0.113.77/32"),
	})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	current := initial
	var onChangeFn func()
	watchDone := make(chan error, 1)
	var stopped atomic.Bool

	tracker := newLocalDeliveryTracker(
		log.NewNOPFactory().Logger(),
		func() (*localDeliverySnapshot, error) {
			mu.Lock()
			snap := current
			mu.Unlock()
			return snap, nil
		},
		func(onChange, _, _ func()) (func(), <-chan error, error) {
			onChangeFn = onChange
			return func() {
				stopped.Store(true)
				close(watchDone)
			}, watchDone, nil
		},
	)

	remote := netip.MustParseAddr("198.51.100.2")
	localRoute := netip.MustParseAddr("203.0.113.77")
	if !tracker.receives(remote) {
		t.Fatal("unstarted tracker must fail closed")
	}

	tracker.Start()
	defer tracker.Close()

	if tracker.receives(remote) {
		t.Fatal("remote destination should not be classified as local")
	}
	if tracker.receives(localRoute) {
		t.Fatal("unconfigured local route should not yet be classified as local")
	}
	if !tracker.receives(netip.MustParseAddr("192.168.77.1")) {
		t.Fatal("initial router address must be classified as local")
	}

	mu.Lock()
	current = updated
	mu.Unlock()
	onChangeFn()

	waitForCondition(t, time.Second, "updated snapshot to classify local route and allow remote transit", func() bool {
		return !tracker.receives(remote) && tracker.receives(localRoute)
	})

	if err := tracker.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !stopped.Load() {
		t.Fatal("Close did not stop the netlink watcher")
	}
}

func TestLocalDeliveryTrackerLossInvalidatesInFlightDump(t *testing.T) {
	preLoss, err := newLocalDeliverySnapshot([]netip.Prefix{
		netip.MustParsePrefix("192.168.77.1/32"),
	})
	if err != nil {
		t.Fatal(err)
	}
	postLoss, err := newLocalDeliverySnapshot([]netip.Prefix{
		netip.MustParsePrefix("192.168.77.1/32"),
		netip.MustParsePrefix("203.0.113.77/32"),
	})
	if err != nil {
		t.Fatal(err)
	}

	var (
		onChangeFn    func()
		onLossFn      func()
		watchDone     = make(chan error, 1)
		loadCall      atomic.Int32
		staleInFlight = make(chan struct{})
		releaseStale  = make(chan struct{})
		freshInFlight = make(chan struct{})
		releaseFresh  = make(chan struct{})
		staleOnce     sync.Once
		freshOnce     sync.Once
	)
	unblockStale := func() { staleOnce.Do(func() { close(releaseStale) }) }
	unblockFresh := func() { freshOnce.Do(func() { close(releaseFresh) }) }

	tracker := newLocalDeliveryTracker(
		log.NewNOPFactory().Logger(),
		func() (*localDeliverySnapshot, error) {
			switch loadCall.Add(1) {
			case 1:
				return preLoss, nil
			case 2:
				close(staleInFlight)
				<-releaseStale
				return preLoss, nil
			default:
				select {
				case <-freshInFlight:
				default:
					close(freshInFlight)
				}
				<-releaseFresh
				return postLoss, nil
			}
		},
		func(onChange, onLoss, _ func()) (func(), <-chan error, error) {
			onChangeFn = onChange
			onLossFn = onLoss
			return func() { close(watchDone) }, watchDone, nil
		},
	)
	tracker.Start()
	// Register tracker.Close first so LIFO t.Cleanup unblocks any blocked load
	// before waiting for tracker.Close() to exit.
	t.Cleanup(func() { _ = tracker.Close() })
	t.Cleanup(unblockFresh)
	t.Cleanup(unblockStale)

	remote := netip.MustParseAddr("198.51.100.2")
	addedLocal := netip.MustParseAddr("203.0.113.77")
	if tracker.receives(remote) {
		t.Fatal("expected healthy initial snapshot to allow remote transit")
	}

	// Start a dump and hold it in flight.
	onChangeFn()
	select {
	case <-staleInFlight:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for in-flight dump to start")
	}

	// Simulate ENOBUFS/loss while the dump is in flight: must fail closed immediately.
	onLossFn()
	if !tracker.receives(remote) {
		t.Fatal("detected netlink loss must immediately fail closed")
	}

	// Let the stale pre-loss dump finish while holding the fresh post-loss dump.
	unblockStale()
	select {
	case <-freshInFlight:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for fresh post-loss dump to start")
	}

	// The stale pre-loss dump must NOT have restored trust.
	if !tracker.receives(remote) {
		t.Fatal("stale in-flight dump must not overwrite fail-closed state after loss")
	}

	// Now let the fresh post-loss dump complete; trust is restored with the new state.
	unblockFresh()
	waitForCondition(t, time.Second, "post-loss dump to restore healthy state", func() bool {
		return !tracker.receives(remote) && tracker.receives(addedLocal)
	})
}

func TestLocalDeliveryTrackerTerminalExitBlocksPublishUntilResubscribe(t *testing.T) {
	initial, err := newLocalDeliverySnapshot([]netip.Prefix{
		netip.MustParsePrefix("192.168.77.1/32"),
	})
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := newLocalDeliverySnapshot([]netip.Prefix{
		netip.MustParsePrefix("192.168.77.1/32"),
		netip.MustParsePrefix("203.0.113.77/32"),
	})
	if err != nil {
		t.Fatal(err)
	}

	var (
		subAttempts  atomic.Int32
		loadCall     atomic.Int32
		onChangeFn   func()
		onDeadFn     func()
		firstDone    = make(chan error, 1)
		dumpInFlight = make(chan struct{})
		releaseDump  = make(chan struct{})
		dumpReturned = make(chan struct{})
		releaseOnce  sync.Once
		resubscribed atomic.Bool
	)
	unblockDump := func() { releaseOnce.Do(func() { close(releaseDump) }) }

	tracker := newLocalDeliveryTracker(
		log.NewNOPFactory().Logger(),
		func() (*localDeliverySnapshot, error) {
			switch loadCall.Add(1) {
			case 1:
				return initial, nil
			case 2:
				close(dumpInFlight)
				<-releaseDump
				close(dumpReturned)
				return initial, nil
			default:
				if resubscribed.Load() {
					return recovered, nil
				}
				return initial, nil
			}
		},
		func(onChange, _, onDead func()) (func(), <-chan error, error) {
			if subAttempts.Add(1) == 1 {
				onChangeFn = onChange
				onDeadFn = onDead
				return func() {}, firstDone, nil
			}
			resubscribed.Store(true)
			done := make(chan error, 1)
			return func() { close(done) }, done, nil
		},
	)
	tracker.retryInitial = 5 * time.Millisecond
	tracker.retryMax = 20 * time.Millisecond

	tracker.Start()
	t.Cleanup(func() { _ = tracker.Close() })
	t.Cleanup(unblockDump)

	remote := netip.MustParseAddr("198.51.100.2")
	addedLocal := netip.MustParseAddr("203.0.113.77")
	if tracker.receives(remote) {
		t.Fatal("expected healthy initial snapshot to allow remote transit")
	}

	// Start an in-flight dump, then simulate terminal watcher death BEFORE
	// firstDone is delivered.
	onChangeFn()
	select {
	case <-dumpInFlight:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for in-flight dump")
	}

	onDeadFn()
	if !tracker.receives(remote) {
		t.Fatal("terminal watcher death must fail closed immediately")
	}

	// Unblock the in-flight dump AND queue another refresh while firstDone is
	// still undelivered; neither may publish while the subscription is dead.
	unblockDump()
	select {
	case <-dumpReturned:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for stale dump to return")
	}
	tracker.Refresh()
	waitForCondition(t, time.Second, "worker to drain refresh channel", func() bool {
		return len(tracker.refresh) == 0
	})
	if !tracker.receives(remote) {
		t.Fatal("reload between terminal invalidation and done delivery must not restore trust")
	}

	// Deliver terminal done; the tracker must resubscribe and recover cleanly.
	firstDone <- errors.New("terminal netlink error")
	close(firstDone)
	waitForCondition(t, time.Second, "resubscription and fresh dump to restore healthy state", func() bool {
		return resubscribed.Load() && !tracker.receives(remote) && tracker.receives(addedLocal)
	})
}

func TestLocalDeliveryTrackerOnChangeInvalidatesImmediately(t *testing.T) {
	initial, err := newLocalDeliverySnapshot([]netip.Prefix{
		netip.MustParsePrefix("192.168.77.1/32"),
	})
	if err != nil {
		t.Fatal(err)
	}
	afterChange, err := newLocalDeliverySnapshot([]netip.Prefix{
		netip.MustParsePrefix("192.168.77.1/32"),
		netip.MustParsePrefix("203.0.113.77/32"),
	})
	if err != nil {
		t.Fatal(err)
	}
	afterRefresh, err := newLocalDeliverySnapshot([]netip.Prefix{
		netip.MustParsePrefix("192.168.77.1/32"),
		netip.MustParsePrefix("203.0.113.77/32"),
		netip.MustParsePrefix("203.0.113.78/32"),
	})
	if err != nil {
		t.Fatal(err)
	}

	var (
		onChangeFn   func()
		watchDone    = make(chan error, 1)
		loadCall     atomic.Int32
		blockChange  = make(chan struct{})
		blockRefresh = make(chan struct{})
		changeOnce   sync.Once
		refreshOnce  sync.Once
	)
	unblockChange := func() { changeOnce.Do(func() { close(blockChange) }) }
	unblockRefresh := func() { refreshOnce.Do(func() { close(blockRefresh) }) }

	tracker := newLocalDeliveryTracker(
		log.NewNOPFactory().Logger(),
		func() (*localDeliverySnapshot, error) {
			switch loadCall.Add(1) {
			case 1:
				return initial, nil
			case 2:
				<-blockChange
				return afterChange, nil
			default:
				<-blockRefresh
				return afterRefresh, nil
			}
		},
		func(onChange, _, _ func()) (func(), <-chan error, error) {
			onChangeFn = onChange
			return func() { close(watchDone) }, watchDone, nil
		},
	)
	tracker.Start()
	t.Cleanup(func() { _ = tracker.Close() })
	t.Cleanup(unblockRefresh)
	t.Cleanup(unblockChange)

	remote := netip.MustParseAddr("198.51.100.2")
	local1 := netip.MustParseAddr("203.0.113.77")
	local2 := netip.MustParseAddr("203.0.113.78")
	if tracker.receives(remote) {
		t.Fatal("expected initial healthy snapshot to allow remote transit")
	}

	// onChange must fail closed immediately while the replacement dump is blocked.
	onChangeFn()
	if !tracker.receives(remote) {
		t.Fatal("onChange must synchronously invalidate snapshot and fail closed")
	}
	unblockChange()
	waitForCondition(t, time.Second, "onChange dump to restore remote transit", func() bool {
		return !tracker.receives(remote) && tracker.receives(local1)
	})

	// Refresh must likewise fail closed immediately until the fresh dump completes.
	tracker.Refresh()
	if !tracker.receives(remote) {
		t.Fatal("Refresh must synchronously invalidate snapshot and fail closed")
	}
	unblockRefresh()
	waitForCondition(t, time.Second, "Refresh dump to restore remote transit", func() bool {
		return !tracker.receives(remote) && tracker.receives(local2)
	})
}

func TestLocalDeliveryTrackerBackoffIgnoresRefreshBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		initial, err := newLocalDeliverySnapshot([]netip.Prefix{
			netip.MustParsePrefix("192.168.77.1/32"),
		})
		if err != nil {
			t.Fatal(err)
		}
		updated, err := newLocalDeliverySnapshot([]netip.Prefix{
			netip.MustParsePrefix("192.168.77.1/32"),
			netip.MustParsePrefix("203.0.113.77/32"),
		})
		if err != nil {
			t.Fatal(err)
		}

		var (
			onChangeFn   func()
			watchDone    = make(chan error, 1)
			loadCall     atomic.Int32
			nextSnapshot atomic.Pointer[localDeliverySnapshot]
		)
		tracker := newLocalDeliveryTracker(
			log.NewNOPFactory().Logger(),
			func() (*localDeliverySnapshot, error) {
				loadCall.Add(1)
				if snapshot := nextSnapshot.Load(); snapshot != nil {
					return snapshot, nil
				}
				return nil, errors.New("dump failed")
			},
			func(onChange, _, _ func()) (func(), <-chan error, error) {
				onChangeFn = onChange
				return func() { close(watchDone) }, watchDone, nil
			},
		)
		const backoff = 80 * time.Millisecond
		tracker.retryInitial = backoff
		tracker.retryMax = 2 * backoff
		tracker.Start()
		defer tracker.Close()
		synctest.Wait()

		remote := netip.MustParseAddr("198.51.100.2")
		addedLocal := netip.MustParseAddr("203.0.113.77")
		if !tracker.receives(remote) {
			t.Fatal("initial failed dump must fail closed")
		}
		if got := loadCall.Load(); got != 1 {
			t.Fatalf("initial load calls = %d, want 1", got)
		}

		// Drain the refresh burst just before the retry deadline without advancing past it.
		nextSnapshot.Store(initial)
		<-time.After(backoff - time.Nanosecond)
		for range 5 {
			onChangeFn()
			tracker.Refresh()
		}
		synctest.Wait()
		if got := loadCall.Load(); got != 1 {
			t.Fatalf("load calls after refresh burst before retry deadline = %d, want 1", got)
		}
		if !tracker.receives(remote) {
			t.Fatal("tracker must remain fail closed before retry")
		}

		// The original retry deadline must restore the healthy snapshot without another refresh.
		<-time.After(time.Nanosecond)
		synctest.Wait()
		if got := loadCall.Load(); got != 2 {
			t.Fatalf("load calls at retry deadline = %d, want 2", got)
		}
		if tracker.receives(remote) || tracker.receives(addedLocal) {
			t.Fatal("scheduled retry did not restore the initial snapshot")
		}

		// Once healthy, the watcher refresh must finish without advancing time.
		nextSnapshot.Store(updated)
		onChangeFn()
		synctest.Wait()
		if got := loadCall.Load(); got != 3 {
			t.Fatalf("load calls after healthy refresh = %d, want 3", got)
		}
		if tracker.receives(remote) || !tracker.receives(addedLocal) {
			t.Fatal("immediate refresh did not publish the updated snapshot")
		}
	})
}

func TestLocalDeliveryTrackerAutoRecovery(t *testing.T) {
	remote := netip.MustParseAddr("198.51.100.2")
	validSnap, err := newLocalDeliverySnapshot([]netip.Prefix{
		netip.MustParsePrefix("192.168.77.1/32"),
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("nil tracker fails closed", func(t *testing.T) {
		var tracker *localDeliveryTracker
		if !tracker.receives(remote) {
			t.Fatal("nil tracker must fail closed")
		}
	})

	t.Run("recovers automatically after transient dump failure", func(t *testing.T) {
		var attempts atomic.Int32
		watchDone := make(chan error, 1)
		tracker := newLocalDeliveryTracker(
			log.NewNOPFactory().Logger(),
			func() (*localDeliverySnapshot, error) {
				if attempts.Add(1) <= 2 {
					return nil, errors.New("transient dump failure")
				}
				return validSnap, nil
			},
			func(_, _, _ func()) (func(), <-chan error, error) {
				return func() { close(watchDone) }, watchDone, nil
			},
		)
		tracker.retryInitial = 5 * time.Millisecond
		tracker.retryMax = 20 * time.Millisecond

		tracker.Start()
		defer tracker.Close()

		if !tracker.receives(remote) {
			t.Fatal("initial load failure must fail closed")
		}
		waitForCondition(t, time.Second, "automatic recovery after transient dump failure", func() bool {
			return !tracker.receives(remote)
		})
	})

	t.Run("recovers automatically after initial watcher subscription failure", func(t *testing.T) {
		var subAttempts atomic.Int32
		tracker := newLocalDeliveryTracker(
			log.NewNOPFactory().Logger(),
			func() (*localDeliverySnapshot, error) { return validSnap, nil },
			func(_, _, _ func()) (func(), <-chan error, error) {
				if subAttempts.Add(1) <= 2 {
					return nil, nil, errors.New("netlink temporarily unavailable")
				}
				done := make(chan error, 1)
				return func() { close(done) }, done, nil
			},
		)
		tracker.retryInitial = 5 * time.Millisecond
		tracker.retryMax = 20 * time.Millisecond

		tracker.Start()
		defer tracker.Close()

		if !tracker.receives(remote) {
			t.Fatal("watcher start error must fail closed")
		}
		waitForCondition(t, time.Second, "automatic resubscription after startup failure", func() bool {
			return !tracker.receives(remote)
		})
	})

	t.Run("fails closed on unexpected watcher exit then resubscribes automatically", func(t *testing.T) {
		var (
			subAttempts atomic.Int32
			firstDone   = make(chan error, 1)
			allowResub  = make(chan struct{})
		)
		tracker := newLocalDeliveryTracker(
			log.NewNOPFactory().Logger(),
			func() (*localDeliverySnapshot, error) { return validSnap, nil },
			func(_, _, _ func()) (func(), <-chan error, error) {
				if subAttempts.Add(1) == 1 {
					return func() {}, firstDone, nil
				}
				select {
				case <-allowResub:
					done := make(chan error, 1)
					return func() { close(done) }, done, nil
				default:
					return nil, nil, errors.New("resubscribe blocked")
				}
			},
		)
		tracker.retryInitial = 5 * time.Millisecond
		tracker.retryMax = 20 * time.Millisecond

		tracker.Start()
		defer tracker.Close()

		if tracker.receives(remote) {
			t.Fatal("remote destination should be allowed while watcher is healthy")
		}

		firstDone <- errors.New("socket closed unexpectedly")
		close(firstDone)

		waitForCondition(t, time.Second, "fail-closed after unexpected watcher exit", func() bool {
			return tracker.receives(remote)
		})

		close(allowResub)
		waitForCondition(t, time.Second, "automatic recovery after watcher exit", func() bool {
			return !tracker.receives(remote)
		})
	})
}

type stubSelfLoopRouter struct {
	adapter.Router
	routed   int
	lastMeta adapter.InboundContext
	lastConn net.Conn
	onClose  N.CloseHandlerFunc
}

func (r *stubSelfLoopRouter) RouteConnectionEx(_ context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.routed++
	r.lastMeta = metadata
	r.lastConn = conn
	r.onClose = onClose
}

type stubAddrConn struct {
	net.Conn
	local  net.Addr
	remote net.Addr
	closed atomic.Bool
}

func (c *stubAddrConn) LocalAddr() net.Addr  { return c.local }
func (c *stubAddrConn) RemoteAddr() net.Addr { return c.remote }
func (c *stubAddrConn) Close() error {
	c.closed.Store(true)
	return nil
}

func TestGatedTProxyNewConnectionSelfLoop(t *testing.T) {
	snap, err := newLocalDeliverySnapshot([]netip.Prefix{
		netip.MustParsePrefix("192.168.77.1/32"),
		netip.MustParsePrefix("203.0.113.77/32"), // local route not bound as interface address
	})
	if err != nil {
		t.Fatal(err)
	}
	tracker := newLocalDeliveryTracker(
		log.NewNOPFactory().Logger(),
		func() (*localDeliverySnapshot, error) { return snap, nil },
		nil,
	)
	tracker.Start()
	defer tracker.Close()

	newInbound := func(router adapter.Router, local *localDeliveryTracker) *gatedTProxy {
		return &gatedTProxy{
			Adapter: inbound.NewAdapter(C.TypeTProxy, "tproxy-in"),
			router:  router,
			logger:  log.NewNOPFactory().Logger(),
			port:    7901,
			local:   local,
		}
	}

	t.Run("local targets on listener port are closed and invoke onClose", func(t *testing.T) {
		for _, target := range []string{"192.168.77.1:7901", "203.0.113.77:7901"} {
			router := &stubSelfLoopRouter{}
			tp := newInbound(router, tracker)
			dst := netip.MustParseAddrPort(target)
			conn := &stubAddrConn{
				local:  net.TCPAddrFromAddrPort(dst),
				remote: &net.TCPAddr{IP: net.IPv4(192, 168, 77, 10), Port: 54321},
			}
			var closeErr error
			closeCalled := false
			tp.NewConnection(context.Background(), conn, adapter.InboundContext{}, func(err error) {
				closeCalled = true
				closeErr = err
			})
			if !conn.closed.Load() {
				t.Errorf("target %s: connection was not closed", target)
			}
			if !closeCalled || !errors.Is(closeErr, errListenerSelfLoop) {
				t.Errorf("target %s: onClose called=%v err=%v, want errListenerSelfLoop", target, closeCalled, closeErr)
			}
			if router.routed != 0 {
				t.Errorf("target %s: expected 0 routed connections, got %d", target, router.routed)
			}
		}
	})

	t.Run("remote target on listener port is forwarded to router", func(t *testing.T) {
		router := &stubSelfLoopRouter{}
		tp := newInbound(router, tracker)
		dst := netip.MustParseAddrPort("198.51.100.2:7901")
		conn := &stubAddrConn{
			local:  net.TCPAddrFromAddrPort(dst),
			remote: &net.TCPAddr{IP: net.IPv4(192, 168, 77, 10), Port: 54321},
		}
		closeCalled := false
		tp.NewConnection(context.Background(), conn, adapter.InboundContext{}, func(error) {
			closeCalled = true
		})
		if conn.closed.Load() {
			t.Fatal("remote target connection must not be closed before routing")
		}
		if closeCalled {
			t.Fatal("onClose must not be invoked early for a forwarded connection")
		}
		if router.routed != 1 {
			t.Fatalf("expected 1 routed connection, got %d", router.routed)
		}
		if got := router.lastMeta.Destination; got != M.SocksaddrFromNetIP(dst) {
			t.Errorf("routed destination = %v, want %v", got, dst)
		}
		if router.onClose == nil {
			t.Error("onClose callback was not passed to router")
		}
	})

	t.Run("unavailable local-delivery state fails closed on listener port only", func(t *testing.T) {
		router := &stubSelfLoopRouter{}
		tp := newInbound(router, nil) // nil tracker => unavailable state

		samePortConn := &stubAddrConn{
			local:  net.TCPAddrFromAddrPort(netip.MustParseAddrPort("198.51.100.2:7901")),
			remote: &net.TCPAddr{IP: net.IPv4(192, 168, 77, 10), Port: 54321},
		}
		var closeErr error
		tp.NewConnection(context.Background(), samePortConn, adapter.InboundContext{}, func(err error) {
			closeErr = err
		})
		if !samePortConn.closed.Load() || !errors.Is(closeErr, errListenerSelfLoop) || router.routed != 0 {
			t.Fatalf("listener-port flow must fail closed when state is unavailable: closed=%v err=%v routed=%d",
				samePortConn.closed.Load(), closeErr, router.routed)
		}

		otherPortConn := &stubAddrConn{
			local:  net.TCPAddrFromAddrPort(netip.MustParseAddrPort("198.51.100.2:443")),
			remote: &net.TCPAddr{IP: net.IPv4(192, 168, 77, 10), Port: 54322},
		}
		tp.NewConnection(context.Background(), otherPortConn, adapter.InboundContext{}, func(error) {})
		if otherPortConn.closed.Load() || router.routed != 1 {
			t.Fatalf("non-listener-port flow must still route when state is unavailable: closed=%v routed=%d",
				otherPortConn.closed.Load(), router.routed)
		}
	})
}
