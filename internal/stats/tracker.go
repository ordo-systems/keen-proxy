// Package stats collects per-outbound traffic rates, unique destinations,
// host totals, and router resource usage directly through sing-box
// adapter.ConnectionTracker rather than the Clash API.
package stats

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

const (
	SampleInterval = 2 * time.Second
	seriesLen      = 900  // 30 minutes at two-second intervals.
	MaxHosts       = 3000 // Per outbound; evict the oldest hosts first.

	// InvalidHost replaces malformed or oversized observed host names in
	// statistics and route journals without affecting routing decisions.
	InvalidHost = "[invalid-host]"
	maxHostLen  = 253
)

// Point is one timestamped traffic-history sample.
type Point struct {
	T      int64   `json:"t"` // unix ms
	Unique int     `json:"unique"`
	Down   float64 `json:"down"` // Bits per second.
	Up     float64 `json:"up"`
}

// Host aggregates device-visible traffic and request counts for one destination.
type Host struct {
	Host     string `json:"host"`
	Down     int64  `json:"down"`
	Up       int64  `json:"up"`
	Requests int64  `json:"requests"`
	LastSeen int64  `json:"last_seen"` // unix ms
}

// Outbound summarizes one exit, either a connection or direct routing.
type Outbound struct {
	Tag       string  `json:"tag"`
	Active    int     `json:"active"`
	Unique    int     `json:"unique"`
	Down      float64 `json:"down"` // Current bits per second.
	Up        float64 `json:"up"`
	DownTotal int64   `json:"down_total"`
	UpTotal   int64   `json:"up_total"`
	PeakDown  float64 `json:"peak_down"`
	PeakUniq  int     `json:"peak_unique"`
	Series    []Point `json:"series"`
	Top       []Host  `json:"top"`
}

// Snapshot combines per-outbound traffic with the latest router resource sample.
type Snapshot struct {
	Outbounds []Outbound `json:"outbounds"`
	System    System     `json:"system"`
}

// conn binds one active flow to its outbound and per-host counters.
type conn struct {
	out      *outbound
	host     *hostStat
	hostName string
}

// hostStat permits byte/request updates without holding the tracker lock.
type hostStat struct {
	down, up, requests atomic.Int64
	lastSeen           atomic.Int64
}

// outbound combines atomic byte totals with lock-protected history and host indexes.
type outbound struct {
	tag              string
	down, up         atomic.Int64 // Cumulative bytes.
	lastDown, lastUp int64
	series           []Point
	hosts            map[string]*hostStat
}

// RouteSelection records the matched outbound, its immediate selection, and
// the terminal routing handoff (which can still pick its exit while dialing).
type RouteSelection struct {
	Routed string
	Member string
	Leaf   string
}

// Tracker implements adapter.ConnectionTracker and lives for the daemon
// lifetime so engine restarts preserve accumulated statistics.
type Tracker struct {
	// OnRoute observes the routed tag and selected leaf, and returns the
	// logical tag to account for. Set it before starting the engine.
	OnRoute func(m adapter.InboundContext, rule adapter.Rule, selection RouteSelection) string

	mu     sync.Mutex
	outs   map[string]*outbound
	active map[*conn]struct{}
	sys    systemSampler
}

// NewTracker creates daemon-lifetime counters without starting the sampler.
func NewTracker() *Tracker {
	return &Tracker{outs: map[string]*outbound{}, active: map[*conn]struct{}{}}
}

func (t *Tracker) outboundLocked(tag string) *outbound {
	o := t.outs[tag]
	if o == nil {
		o = &outbound{tag: tag, hosts: map[string]*hostStat{}}
		t.outs[tag] = o
	}
	return o
}

// HostOf returns the normalized observed domain, falling back to the
// destination address. Malformed or oversized host names collapse to
// InvalidHost so observation tables stay bounded without altering routing.
func HostOf(m adapter.InboundContext) string {
	if m.Domain != "" {
		return normalizeHost(m.Domain)
	}
	if m.Destination.Fqdn != "" {
		return normalizeHost(m.Destination.Fqdn)
	}
	if m.Destination.Addr.IsValid() {
		return m.Destination.Addr.Unmap().String()
	}
	return InvalidHost
}

func normalizeHost(raw string) string {
	if raw == "" || len(raw) > maxHostLen+1 {
		return InvalidHost
	}
	// An IP literal starts with an ASCII digit (IPv4) or contains ':' (IPv6,
	// mapped, or bracketed). Bracketed IPv4 has neither and stays out; a
	// numeric-leading DNS name enters the parse, fails, and falls through.
	if (raw[0] >= '0' && raw[0] <= '9') || strings.Contains(raw, ":") {
		literal := raw
		if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
			literal = raw[1 : len(raw)-1]
		}
		if addr, err := netip.ParseAddr(literal); err == nil && addr.Zone() == "" {
			return addr.Unmap().String()
		}
	}
	s := strings.TrimSuffix(raw, ".")
	if !isValidDNSName(s) {
		return InvalidHost
	}
	return strings.ToLower(s)
}

func isValidDNSName(s string) bool {
	if len(s) == 0 || len(s) > maxHostLen {
		return false
	}
	allDigitsOrDots := true
	labelStart := 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) && s[i] != '.' {
			c := s[i]
			if !isHostChar(c) {
				return false
			}
			if c < '0' || c > '9' {
				allDigitsOrDots = false
			}
			continue
		}
		labelLen := i - labelStart
		if labelLen == 0 || labelLen > 63 || s[labelStart] == '-' || s[i-1] == '-' {
			return false
		}
		labelStart = i + 1
	}
	return !allDigitsOrDots
}

func isHostChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-'
}

// Resolve unwraps fallback selectors to the outbound currently selected for traffic.
func Resolve(out adapter.Outbound) adapter.Outbound {
	leaf, _ := resolve(out, "tcp")
	return leaf
}

func resolve(out adapter.Outbound, network string) (leaf, member adapter.Outbound) {
	member = out
	for i := 0; i < 4 && out != nil; i++ {
		g, ok := out.(adapter.OutboundGroup)
		if !ok {
			break
		}
		next := g.Selected(network)
		if next == nil {
			break
		}
		if i == 0 {
			member = next
		}
		out = next
	}
	return out, member
}

// route uses the core's captured routing handoff for both accounting and logs.
// lx.37 records nested selectors but not dialer detours, and can stop at a
// group that picks during dialing. Do not chase live selections past that cut.
func (t *Tracker) route(m adapter.InboundContext, rule adapter.Rule, out adapter.Outbound, network string) *conn {
	selection := RouteSelection{Routed: "direct", Member: "direct", Leaf: "direct"}
	if chain := m.OutboundChain; len(chain) > 0 {
		routed := chain[0].Tag()
		selection = RouteSelection{Routed: routed, Member: routed, Leaf: chain[len(chain)-1].Tag()}
		if len(chain) > 1 {
			selection.Member = chain[1].Tag()
		}
	} else if out != nil {
		leaf, member := resolve(out, network)
		selection = RouteSelection{Routed: out.Tag(), Member: member.Tag(), Leaf: leaf.Tag()}
	}
	tag := selection.Leaf
	if t.OnRoute != nil {
		tag = t.OnRoute(m, rule, selection)
	}
	return t.open(m, tag)
}

// open bounds retained hosts and registers a new active connection.
// It owns t.mu while updating shared host and connection maps.
func (t *Tracker) open(m adapter.InboundContext, tag string) *conn {
	name := HostOf(m)
	t.mu.Lock()
	defer t.mu.Unlock()
	o := t.outboundLocked(tag)
	h := o.hosts[name]
	if h == nil {
		if len(o.hosts) >= MaxHosts {
			evictOldest(o.hosts)
		}
		h = &hostStat{}
		o.hosts[name] = h
	}
	h.requests.Add(1)
	h.lastSeen.Store(time.Now().UnixMilli())
	c := &conn{out: o, host: h, hostName: name}
	t.active[c] = struct{}{}
	return c
}

func evictOldest(hosts map[string]*hostStat) {
	var oldest string
	var ts int64 = 1<<63 - 1
	for name, h := range hosts {
		if v := h.lastSeen.Load(); v < ts {
			oldest, ts = name, v
		}
	}
	delete(hosts, oldest)
}

func (t *Tracker) close(c *conn) {
	t.mu.Lock()
	delete(t.active, c)
	t.mu.Unlock()
}

// counters maps inbound reads to device upload and inbound writes to download.
func (c *conn) counters() (read, write []N.CountFunc) {
	read = []N.CountFunc{func(n int64) { c.out.up.Add(n); c.host.up.Add(n) }}
	write = []N.CountFunc{func(n int64) {
		c.out.down.Add(n)
		c.host.down.Add(n)
		c.host.lastSeen.Store(time.Now().UnixMilli())
	}}
	return read, write
}

// RoutedConnection wraps a routed TCP stream with upload/download and lifetime accounting.
func (t *Tracker) RoutedConnection(_ context.Context, nc net.Conn, m adapter.InboundContext, rule adapter.Rule, out adapter.Outbound) net.Conn {
	c := t.route(m, rule, out, "tcp")
	r, w := c.counters()
	return &trackedConn{CounterConn: bufio.NewCounterConn(nc, r, w), done: func() { t.close(c) }}
}

// RoutedPacketConnection wraps a routed packet stream with traffic and lifetime accounting.
func (t *Tracker) RoutedPacketConnection(_ context.Context, pc N.PacketConn, m adapter.InboundContext, rule adapter.Rule, out adapter.Outbound) N.PacketConn {
	c := t.route(m, rule, out, "udp")
	r, w := c.counters()
	return &trackedPacketConn{CounterPacketConn: bufio.NewCounterPacketConn(pc, r, w), done: func() { t.close(c) }}
}

// RoutedFlow leaves native flow tracking unsupported; stream wrappers supply accounting.
func (t *Tracker) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return nil
}

// trackedConn attaches exactly-once flow completion to a counted TCP connection.
type trackedConn struct {
	*bufio.CounterConn
	once sync.Once
	done func()
}

// Close accounts for TCP completion once before closing the underlying connection.
func (c *trackedConn) Close() error {
	c.once.Do(c.done)
	return c.CounterConn.Close()
}

// Upstream exposes the counting wrapper to engine connection introspection.
func (c *trackedConn) Upstream() any { return c.CounterConn }

// trackedPacketConn attaches exactly-once completion to a counted packet session.
type trackedPacketConn struct {
	*bufio.CounterPacketConn
	once sync.Once
	done func()
}

// Close accounts for packet-session completion once before closing the socket.
func (c *trackedPacketConn) Close() error {
	c.once.Do(c.done)
	return c.CounterPacketConn.Close()
}

// Upstream exposes the packet counter without bypassing its tracking wrapper.
func (c *trackedPacketConn) Upstream() any { return c.CounterPacketConn }

// Run samples traffic history every SampleInterval until ctx is canceled.
func (t *Tracker) Run(ctx context.Context) {
	tick := time.NewTicker(SampleInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			t.sample(now)
		}
	}
}

// sample holds t.mu while deriving interval bit rates, unique active hosts, and bounded history.
func (t *Tracker) sample(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sys.sample("/proc")
	unique := map[*outbound]map[string]struct{}{}
	for c := range t.active {
		u := unique[c.out]
		if u == nil {
			u = map[string]struct{}{}
			unique[c.out] = u
		}
		u[c.hostName] = struct{}{}
	}
	secs := SampleInterval.Seconds()
	for _, o := range t.outs {
		down, up := o.down.Load(), o.up.Load()
		p := Point{
			T:      now.UnixMilli(),
			Unique: len(unique[o]),
			Down:   float64(down-o.lastDown) * 8 / secs,
			Up:     float64(up-o.lastUp) * 8 / secs,
		}
		o.lastDown, o.lastUp = down, up
		o.series = append(o.series, p)
		if len(o.series) > seriesLen {
			o.series = o.series[len(o.series)-seriesLen:]
		}
	}
}

// Snapshot returns current panel statistics, optionally including history.
func (t *Tracker) Snapshot(withSeries bool) Snapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	active := map[*outbound]int{}
	for c := range t.active {
		active[c.out]++
	}
	snap := Snapshot{System: t.sys.last}
	for _, o := range t.outs {
		out := Outbound{Tag: o.tag, Active: active[o], DownTotal: o.down.Load(), UpTotal: o.up.Load()}
		for _, p := range o.series {
			out.PeakDown = max(out.PeakDown, p.Down)
			out.PeakUniq = max(out.PeakUniq, p.Unique)
		}
		if n := len(o.series); n > 0 {
			last := o.series[n-1]
			out.Unique, out.Down, out.Up = last.Unique, last.Down, last.Up
		}
		if withSeries {
			out.Series = append([]Point(nil), o.series...)
		}
		out.Top, _ = topHosts(o.hosts, 5, "", func(a, b Host) bool { return a.Requests > b.Requests })
		snap.Outbounds = append(snap.Outbounds, out)
	}
	sort.Slice(snap.Outbounds, func(i, j int) bool { return snap.Outbounds[i].Tag < snap.Outbounds[j].Tag })
	return snap
}

// Idle reports whether the running core has any tracked flows.
func (t *Tracker) Idle() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.active) == 0
}

// Retire drops history and host records for a tag once its last flow closes,
// so credential rotations do not grow tracker memory without bound. It
// reports whether retirement is complete, including tags that never had flows.
func (t *Tracker) Retire(tag string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.outs[tag] == nil {
		return true
	}
	for c := range t.active {
		if c.out.tag == tag {
			return false
		}
	}
	delete(t.outs, tag)
	return true
}

// Hosts returns the busiest filtered hosts for one outbound and the number of
// hosts matching the query before the limit, so callers can tell whether more exist.
func (t *Tracker) Hosts(tag, query string, limit int) (list []Host, total int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	o := t.outs[tag]
	if o == nil {
		return []Host{}, 0
	}
	return topHosts(o.hosts, limit, strings.ToLower(query), func(a, b Host) bool { return a.Down > b.Down })
}

// topHosts snapshots atomic counters, filters host names, sorts, and applies a positive limit.
// It also returns the match count before limiting.
// The caller protects the host map from concurrent structural changes.
func topHosts(hosts map[string]*hostStat, limit int, query string, less func(a, b Host) bool) ([]Host, int) {
	// Snapshot asks for 5 rows and the panel preview asks for 10, so only small
	// positive limits keep a bounded sorted slice instead of sorting every match.
	bounded := limit > 0 && limit <= 10
	capHint := len(hosts)
	if bounded {
		capHint = min(limit, capHint)
	}
	out := make([]Host, 0, capHint)
	matched := 0
	for name, h := range hosts {
		if query != "" && !strings.Contains(name, query) {
			continue
		}
		host := Host{Host: name, Down: h.down.Load(), Up: h.up.Load(), Requests: h.requests.Load(), LastSeen: h.lastSeen.Load()}
		matched++
		if !bounded {
			out = append(out, host)
			continue
		}
		if len(out) < limit {
			out = append(out, Host{})
		} else if !less(host, out[limit-1]) {
			continue
		}
		i := len(out) - 1
		for i > 0 && less(host, out[i-1]) {
			out[i] = out[i-1]
			i--
		}
		out[i] = host
	}
	if !bounded {
		sort.Slice(out, func(i, j int) bool { return less(out[i], out[j]) })
		if limit > 0 && len(out) > limit {
			out = out[:limit]
		}
	}
	return out, matched
}
