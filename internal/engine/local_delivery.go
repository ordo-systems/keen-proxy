package engine

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/log"
	"go4.org/netipx"
)

const (
	defaultLocalDeliveryRetryInitial = 100 * time.Millisecond
	defaultLocalDeliveryRetryMax     = 5 * time.Second
)

var ipv4LimitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// LocalDelivery reports whether a destination may reach a local listener. It
// reads fresh routing state for infrequent recursion checks and fails closed.
func LocalDelivery(addr netip.Addr) bool {
	snapshot, err := loadPlatformLocalDelivery()
	return err != nil || snapshot.receives(addr)
}

// localDeliverySnapshot is an immutable view of destinations delivered locally
// by this host under normal routing (excluding TPROXY policy tables). A nil or
// invalid snapshot fails closed so uncertain listener-port flows are never
// forwarded to Direct in a self-loop.
type localDeliverySnapshot struct {
	set   *netipx.IPSet
	valid bool
}

func newLocalDeliverySnapshot(prefixes []netip.Prefix) (*localDeliverySnapshot, error) {
	var builder netipx.IPSetBuilder
	for _, prefix := range prefixes {
		if !prefix.IsValid() {
			continue
		}
		addr := prefix.Addr().Unmap().WithZone("")
		bits := prefix.Bits()
		if prefix.Addr().Is4In6() {
			bits -= 96
		}
		if bits < 0 || bits > addr.BitLen() {
			continue
		}
		builder.AddPrefix(netip.PrefixFrom(addr, bits).Masked())
	}
	set, err := builder.IPSet()
	if err != nil {
		return nil, err
	}
	return &localDeliverySnapshot{set: set, valid: true}, nil
}

// receives reports whether a packet addressed to addr is delivered locally.
// Multicast counts as local: the wildcard listener joins groups on every
// interface, IPv4 groups have no local-table route, and no intercepted flow
// has a multicast destination. When the snapshot is missing or invalid, it
// returns true (fail closed).
func (s *localDeliverySnapshot) receives(addr netip.Addr) bool {
	if s == nil || !s.valid {
		return true
	}
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr == ipv4LimitedBroadcast {
		return true
	}
	return s.set != nil && s.set.Contains(addr)
}

// snapshotFromInterfaceAddrs builds a local-delivery snapshot from interface
// addresses and IPv4 directed broadcasts (used on non-Linux platforms).
func snapshotFromInterfaceAddrs(assigned []net.Addr) (*localDeliverySnapshot, error) {
	var prefixes []netip.Prefix
	for _, a := range assigned {
		subnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(subnet.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(ip, ip.BitLen()))
		// RFC 3021 /31 and /32 subnets have no broadcast address.
		if ones, bits := subnet.Mask.Size(); ip.Is4() && bits == 32 && ones <= 30 {
			broadcast := ip.As4()
			for i := range broadcast {
				broadcast[i] |= ^subnet.Mask[i]
			}
			prefixes = append(prefixes, netip.PrefixFrom(netip.AddrFrom4(broadcast), 32))
		}
	}
	return newLocalDeliverySnapshot(prefixes)
}

// localDeliveryWatcher subscribes to host network changes. onChange is called
// when a relevant route/address change is observed, onLoss is called when event
// delivery may have been dropped (e.g. ENOBUFS) while the subscription stays
// alive, and onDead is called synchronously when the subscription terminates so
// no in-flight or queued reload can publish before a replacement subscription
// is established. Calling stop must unblock the watcher and close done.
type localDeliveryWatcher func(onChange, onLoss, onDead func()) (stop func(), done <-chan error, err error)

// localDeliveryTracker caches local-delivery destinations in an atomic snapshot
// updated outside the packet receive loop. If reliable state cannot be loaded
// or observed, it fails closed immediately and retries with bounded backoff
// until healthy or closed.
type localDeliveryTracker struct {
	logger       log.ContextLogger
	load         func() (*localDeliverySnapshot, error)
	watch        localDeliveryWatcher
	retryInitial time.Duration
	retryMax     time.Duration
	snapshot     atomic.Pointer[localDeliverySnapshot]

	closed atomic.Bool

	// Lock ordering: mu -> stateMu. Neither lock is held on the packet path
	// or across blocking load/watch calls.
	mu        sync.Mutex
	started   bool
	watchStop func()
	stopCh    chan struct{}
	refresh   chan struct{}
	done      chan struct{}

	stateMu   sync.Mutex
	epoch     uint64
	nextSub   uint64
	activeSub uint64
}

func newLocalDeliveryTracker(logger log.ContextLogger, load func() (*localDeliverySnapshot, error), watch localDeliveryWatcher) *localDeliveryTracker {
	return &localDeliveryTracker{
		logger:       logger,
		load:         load,
		watch:        watch,
		retryInitial: defaultLocalDeliveryRetryInitial,
		retryMax:     defaultLocalDeliveryRetryMax,
	}
}

// Start subscribes to network updates (if supported) before performing the
// initial snapshot load so changes during startup are not missed. Any startup
// failure leaves the tracker fail-closed and schedules bounded-backoff retries.
func (t *localDeliveryTracker) Start() {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.started || t.closed.Load() {
		t.mu.Unlock()
		return
	}
	t.started = true
	refresh := make(chan struct{}, 1)
	stopCh := make(chan struct{})
	done := make(chan struct{})
	t.refresh = refresh
	t.stopCh = stopCh
	t.done = done
	t.mu.Unlock()

	var watchDone <-chan error
	needRetry := false
	if t.watch != nil {
		var err error
		watchDone, err = t.startWatch()
		if err != nil {
			t.invalidate()
			needRetry = true
			if t.logger != nil {
				t.logger.Warn("start local-delivery watcher; failing closed and retrying: ", err)
			}
		} else if !t.reload() {
			needRetry = true
		}
	} else if !t.reload() {
		needRetry = true
	}

	go t.run(refresh, stopCh, watchDone, needRetry, done)
}

// Refresh invalidates the cached snapshot and schedules a reload on the
// tracker's background goroutine.
func (t *localDeliveryTracker) Refresh() {
	if t == nil || t.closed.Load() {
		return
	}
	t.invalidate()
	t.signalRefresh()
}

// Close stops any active watcher and waits for the background goroutine to exit.
func (t *localDeliveryTracker) Close() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	if t.closed.Swap(true) {
		t.mu.Unlock()
		return nil
	}
	stopCh := t.stopCh
	stop := t.watchStop
	done := t.done
	t.watchStop = nil
	t.mu.Unlock()
	if stopCh != nil {
		close(stopCh)
	}
	if stop != nil {
		stop()
	}
	if done != nil {
		<-done
	}
	return nil
}

// receives checks the latest atomic snapshot without blocking on syscalls or locks.
func (t *localDeliveryTracker) receives(addr netip.Addr) bool {
	if t == nil {
		return true
	}
	return t.snapshot.Load().receives(addr)
}

func (t *localDeliveryTracker) invalidate() {
	t.stateMu.Lock()
	t.epoch++
	t.snapshot.Store(nil)
	t.stateMu.Unlock()
}

func (t *localDeliveryTracker) markWatcherDown() {
	t.stateMu.Lock()
	t.activeSub = 0
	t.epoch++
	t.snapshot.Store(nil)
	t.stateMu.Unlock()
}

func (t *localDeliveryTracker) signalRefresh() {
	t.mu.Lock()
	refresh := t.refresh
	t.mu.Unlock()
	if refresh != nil {
		select {
		case refresh <- struct{}{}:
		default:
		}
	}
}

func (t *localDeliveryTracker) startWatch() (<-chan error, error) {
	t.stateMu.Lock()
	t.nextSub++
	subID := t.nextSub
	subDead := false
	t.stateMu.Unlock()

	onChange := func() {
		t.stateMu.Lock()
		active := !subDead && t.activeSub == subID
		if active {
			t.epoch++
			t.snapshot.Store(nil)
		}
		t.stateMu.Unlock()
		if active {
			t.signalRefresh()
		}
	}
	onLoss := func() {
		t.stateMu.Lock()
		active := !subDead && t.activeSub == subID
		if active {
			t.epoch++
			t.snapshot.Store(nil)
		}
		t.stateMu.Unlock()
		if active {
			t.signalRefresh()
		}
	}
	onDead := func() {
		t.stateMu.Lock()
		subDead = true
		if t.activeSub == subID {
			t.activeSub = 0
		}
		if t.activeSub == 0 {
			t.epoch++
			t.snapshot.Store(nil)
		}
		t.stateMu.Unlock()
	}
	stop, watchDone, err := t.watch(onChange, onLoss, onDead)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	if t.closed.Load() {
		t.mu.Unlock()
		if stop != nil {
			stop()
		}
		return nil, net.ErrClosed
	}
	t.watchStop = stop
	t.stateMu.Lock()
	if subDead {
		t.activeSub = 0
		t.epoch++
		t.snapshot.Store(nil)
	} else {
		t.activeSub = subID
		t.epoch++
	}
	t.stateMu.Unlock()
	t.mu.Unlock()
	return watchDone, nil
}

func (t *localDeliveryTracker) run(refresh <-chan struct{}, stopCh <-chan struct{}, watchDone <-chan error, needRetry bool, done chan<- struct{}) {
	defer func() {
		t.mu.Lock()
		stop := t.watchStop
		t.watchStop = nil
		t.mu.Unlock()
		if stop != nil {
			stop()
		}
		close(done)
	}()

	var (
		retryTimer *time.Timer
		retryC     <-chan time.Time
		backoff    time.Duration
	)
	stopRetry := func() {
		if retryTimer != nil {
			if !retryTimer.Stop() {
				select {
				case <-retryTimer.C:
				default:
				}
			}
			retryTimer = nil
		}
		retryC = nil
		backoff = 0
	}
	defer stopRetry()

	scheduleRetry := func() {
		if retryTimer != nil {
			return
		}
		if backoff == 0 {
			backoff = t.retryInitial
			if backoff <= 0 {
				backoff = defaultLocalDeliveryRetryInitial
			}
		} else {
			maxBackoff := t.retryMax
			if maxBackoff <= 0 {
				maxBackoff = defaultLocalDeliveryRetryMax
			}
			backoff = min(backoff*2, maxBackoff)
		}
		retryTimer = time.NewTimer(backoff)
		retryC = retryTimer.C
	}

	if needRetry {
		scheduleRetry()
	}

	for {
		select {
		case <-stopCh:
			return
		case <-refresh:
			if t.closed.Load() {
				return
			}
			if t.watch != nil && watchDone == nil {
				// Watcher is currently down; let retry resubscribe before reloading.
				scheduleRetry()
				continue
			}
			if retryTimer != nil {
				// Already fail-closed and waiting for bounded dump backoff.
				continue
			}
			if t.reload() {
				stopRetry()
			} else {
				scheduleRetry()
			}
		case <-retryC:
			retryTimer = nil
			retryC = nil
			if t.closed.Load() {
				return
			}
			if t.watch != nil && watchDone == nil {
				var err error
				watchDone, err = t.startWatch()
				if err != nil {
					t.invalidate()
					if t.logger != nil {
						t.logger.Warn("retry local-delivery watcher; failing closed: ", err)
					}
					scheduleRetry()
					continue
				}
			}
			if t.reload() {
				stopRetry()
			} else {
				scheduleRetry()
			}
		case err, ok := <-watchDone:
			watchDone = nil
			t.markWatcherDown()
			if t.closed.Load() {
				return
			}
			if t.logger != nil {
				if ok && err != nil {
					t.logger.Warn("local-delivery watcher stopped; failing closed and retrying: ", err)
				} else {
					t.logger.Warn("local-delivery watcher stopped; failing closed and retrying")
				}
			}
			scheduleRetry()
		}
	}
}

// reload fetches a fresh snapshot and publishes it only if no newer change,
// loss, or watcher failure occurred while the load was in flight. Returns
// false when the load failed and the caller should schedule a retry.
func (t *localDeliveryTracker) reload() bool {
	if t.closed.Load() {
		return true
	}
	if t.load == nil {
		t.invalidate()
		return false
	}

	t.stateMu.Lock()
	if t.watch != nil && t.activeSub == 0 {
		t.snapshot.Store(nil)
		t.stateMu.Unlock()
		return false
	}
	startEpoch := t.epoch
	t.stateMu.Unlock()

	snap, err := t.load()
	if t.closed.Load() {
		return true
	}
	if err != nil || snap == nil || !snap.valid {
		t.invalidate()
		if t.logger != nil && err != nil {
			t.logger.Warn("refresh local-delivery state; failing closed: ", err)
		}
		return false
	}

	t.stateMu.Lock()
	if t.closed.Load() {
		t.stateMu.Unlock()
		return true
	}
	if t.watch != nil && t.activeSub == 0 {
		t.snapshot.Store(nil)
		t.stateMu.Unlock()
		return false
	}
	if t.epoch != startEpoch {
		// A newer change or loss happened while load() was in flight; discard
		// the stale dump and trigger a fresh reload.
		t.stateMu.Unlock()
		t.signalRefresh()
		return true
	}
	t.snapshot.Store(snap)
	t.stateMu.Unlock()
	return true
}
