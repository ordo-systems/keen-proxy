package daemon

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/configstore"
	"github.com/ordo-systems/keen-proxy/internal/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/filterlist"
	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/stats"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

// DNSInfo summarizes the latest DNS route and cumulative fallback and block counts.
type DNSInfo struct {
	Route     string    `json:"route"`
	Checked   time.Time `json:"checked"`
	Fallbacks uint64    `json:"fallbacks"`
	Blocked   uint64    `json:"blocked"`
}

// PreviousConfig loads the validated snapshot saved before the latest persisted change.
func (d *Daemon) PreviousConfig() (*model.Config, error) {
	return configstore.Previous(d.opt.ConfigPath)
}

// DNSCheck reports a single resolver probe with latency in milliseconds.
type DNSCheck struct {
	RCode   int    `json:"rcode"`
	Latency int64  `json:"latency_ms"`
	Route   string `json:"route"`
	Error   string `json:"error,omitempty"`
	Demo    bool   `json:"demo,omitempty"`
}

// DNSInfo returns the last resolver check under the feature-state lock.
func (d *Daemon) DNSInfo() DNSInfo { d.featureMu.Lock(); defer d.featureMu.Unlock(); return d.dnsInfo }

// FilterStatus reports the state of each configured DNS filter snapshot.
func (d *Daemon) FilterStatus() []filterlist.State { return d.filters.Status() }

// RefreshFilters manually refreshes enabled lists without requiring automatic updates.
func (d *Daemon) RefreshFilters(ctx context.Context) error { return d.filters.Refresh(ctx, false) }

// runFilterUpdates checks for due filter refreshes hourly until cancellation.
func (d *Daemon) runFilterUpdates(ctx context.Context) {
	for {
		if err := d.filters.Refresh(ctx, true); err != nil {
			d.log.Warn("filter update", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

// managedConn releases dial-context resources exactly once when closed.
type managedConn struct {
	net.Conn
	once           sync.Once
	done           func()
	engineLifetime context.Context // nil for transports outside the engine
}

// Close closes the socket and releases its cancellation bridge on the first call.
func (c *managedConn) Close() error { err := c.Conn.Close(); c.once.Do(c.done); return err }

// Write prevents an idle TLS connection from sending a new query after its
// engine generation has been retired, even before its close callback runs.
func (c *managedConn) Write(p []byte) (int, error) {
	if c.engineLifetime != nil {
		if err := c.engineLifetime.Err(); err != nil {
			return 0, err
		}
	}
	return c.Conn.Write(p)
}

// dnsOutboundPrefix selects the kind of route tag compiled for this configuration.
func dnsOutboundPrefix(cfg *model.Config, id string) string {
	if cfg != nil {
		if cfg.SubscriptionByID(id) != nil {
			return compile.SubscriptionTagPrefix
		}
		for _, cn := range cfg.Connections {
			if cn.ID == id && (cn.Fallback != "" || cn.Disabled) {
				return compile.FailoverTagPrefix
			}
		}
	}
	return ""
}

type dnsDirectDial func(context.Context, string, string, string) (net.Conn, error)

type dnsQueryGenerationKey struct{}

func (d *Daemon) snapshotDNSQuery(ctx context.Context) context.Context {
	return context.WithValue(ctx, dnsQueryGenerationKey{}, d.eng.Generation())
}

// dnsDial follows a connection selector but rejects direct exits; direct DNS fallback
// uses the separate explicit resolver policy.
func (d *Daemon) dnsDial(id, tag string, direct dnsDirectDial) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if generation, ok := ctx.Value(fakeIPGenerationKey{}).(engine.Generation); ok {
			out, engCtx, found := generation.DNSOutbound(tag)
			return dialDNSOutbound(ctx, network, address, id, out, engCtx, found, direct)
		}
		gen, captured := ctx.Value(dnsQueryGenerationKey{}).(engine.Generation)
		if !captured {
			gen = d.eng.Generation()
		}
		out, engCtx, ok := d.eng.OutboundAt(tag, gen)
		return dialDNSOutbound(ctx, network, address, id, out, engCtx, ok, direct)
	}
}

// scopedDNSDial uses the query's captured generation on every attempt, including
// a TCP retry after a truncated UDP reply.
func (d *Daemon) scopedDNSDial(tag string, queryGeneration func(context.Context) engine.Generation, direct dnsDirectDial) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		out, engCtx, ok := d.eng.OutboundAt(tag, queryGeneration(ctx))
		return dialDNSOutbound(ctx, network, address, tag, out, engCtx, ok, direct)
	}
}

// dnsSelectorCanDial checks the fixed membership, not just the current leaf:
// reselection during a native dial must not reach direct or an opaque group.
func dnsSelectorCanDial(ctx context.Context, group adapter.OutboundGroup) bool {
	if group.Type() != "selector" {
		return false
	}
	manager := service.FromContext[adapter.OutboundManager](ctx)
	if manager == nil {
		return false
	}
	for _, tag := range group.All() {
		member, ok := manager.Outbound(tag)
		if !ok || member.Type() == "direct" || member.Tag() == model.TargetDirect {
			return false
		}
		if _, nested := member.(adapter.OutboundGroup); nested {
			return false
		}
	}
	return true
}

// dialDNSOutbound admits a route in its captured generation and hands the
// caller a connection whose lifetime is bound to that generation.
func dialDNSOutbound(ctx context.Context, network, address, id string, out adapter.Outbound, engCtx context.Context, ok bool, direct dnsDirectDial) (net.Conn, error) {
	if !ok {
		return nil, fmt.Errorf("DNS connection %s is not running", id)
	}
	leaf := stats.Resolve(out)
	if leaf == nil || leaf.Tag() == model.TargetDirect {
		return nil, fmt.Errorf("DNS: direct in connection chain, use an explicit fallback")
	}
	if direct != nil {
		if _, unresolved := leaf.(adapter.OutboundGroup); unresolved {
			return nil, fmt.Errorf("DNS connection %s has no tunnel selected", id)
		}
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}
	dctx, release := dnsOutboundDialContext(ctx, engCtx)
	dst := M.ParseSocksaddrHostPort(host, uint16(p))
	conn, detach, err := openDNSOutbound(dctx, engCtx, network, address, id, dst, out, leaf, direct)
	if err != nil {
		release()
		return nil, err
	}
	closeOnEngineStop := context.AfterFunc(engCtx, func() { _ = conn.Close() })
	return &managedConn{Conn: conn, engineLifetime: engCtx, done: func() {
		closeOnEngineStop()
		if detach != nil {
			detach()
		}
		release()
	}}, nil
}

// dnsOutboundDialContext keeps engine services available to the dial while
// forwarding query cancellation without binding the pooled socket to the query.
func dnsOutboundDialContext(ctx, engCtx context.Context) (context.Context, func()) {
	var dialCtx context.Context
	var cancel context.CancelFunc
	if deadline, ok := ctx.Deadline(); ok {
		dialCtx, cancel = context.WithDeadline(engCtx, deadline)
	} else {
		dialCtx, cancel = context.WithCancel(engCtx)
	}
	stop := context.AfterFunc(ctx, cancel)
	return dialCtx, func() {
		stop()
		cancel()
	}
}

// openDNSOutbound uses the original outbound for unguarded callers. A guarded
// dial uses the checked leaf unless the selector itself is safe to dial.
func openDNSOutbound(ctx, engCtx context.Context, network, address, id string, dst M.Socksaddr, out, leaf adapter.Outbound, direct dnsDirectDial) (net.Conn, func(), error) {
	if direct == nil {
		conn, err := out.DialContext(ctx, network, dst)
		return conn, nil, err
	}
	group, grouped := out.(adapter.OutboundGroup)
	native := grouped && dnsSelectorCanDial(engCtx, group)
	var conn net.Conn
	var err error
	switch {
	case native:
		// Native selector dials register the socket as internal, so a
		// subscription switch retires it without touching client flows.
		conn, err = out.DialContext(ctx, network, dst)
	case leaf.Type() == "direct":
		conn, err = direct(ctx, network, address, leaf.Tag())
	default:
		conn, err = leaf.DialContext(ctx, network, dst)
	}
	if err != nil || !grouped {
		return conn, nil, err
	}
	return claimDNSOutboundGroupConn(group, leaf, conn, id, native)
}

// claimDNSOutboundGroupConn tracks guarded leaf dials before checking whether
// reselection retired them. Native dials already registered the connection.
func claimDNSOutboundGroupConn(group adapter.OutboundGroup, leaf adapter.Outbound, conn net.Conn, id string, native bool) (net.Conn, func(), error) {
	var detach func()
	if !native {
		detach = group.AttachConnection(conn)
	}
	if stats.Resolve(group) == leaf {
		return conn, detach, nil
	}
	_ = conn.Close()
	if detach != nil {
		detach()
	}
	return nil, nil, fmt.Errorf("DNS connection %s changed during dial", id)
}

// dnsConfig translates validated DNS policy into frontend transports and fallback behavior.
func (d *Daemon) dnsConfig(cfg model.DNS, routes *model.Config) dnsfront.Config {
	c := dnsfront.Config{Listen: cfg.Listen, Timeout: 5 * time.Second, Bootstrap: cfg.Bootstrap, RequireBootstrap: cfg.Route != "", Route: cfg.Route, Log: d.log}
	for _, raw := range cfg.Upstreams {
		u, _ := model.ParseUpstream(raw)
		c.Upstreams = append(c.Upstreams, u)
		if raw == cfg.ClientIPUpstream && raw != "" {
			c.ClientIPUpstream = &u
		}
	}
	if cfg.Route == "" {
		c.Fallback = cfg.Fallback
	}
	if cfg.Route == "connection" {
		c.DialContext = d.dnsDial(cfg.Connection, dnsOutboundPrefix(routes, cfg.Connection)+cfg.Connection, dnsVPNDialer(routes, cfg))
		c.Route = "connection:" + cfg.Connection
		c.DirectFallback = cfg.Failure == "direct"
	}
	return c
}

// dnsUDPFallbackEndpoint is used only for client listeners and explicit checks,
// never for generic service or protected DNS resolution.
func dnsUDPFallbackEndpoint(cfg model.DNS) netip.AddrPort {
	if cfg.Route != "connection" || cfg.Failure != "direct" || cfg.UDPFallback == "" {
		return netip.AddrPort{}
	}
	ip, _ := netip.ParseAddrPort(cfg.UDPFallback)
	return ip
}

func scopedDNSListen(cfg *model.Config) string {
	if cfg != nil && cfg.OpenWrtScope != nil {
		return cfg.OpenWrtScope.DNSListen
	}
	return ""
}

// CheckDNS probes a validated draft through its DNS policy without applying it.
func (d *Daemon) CheckDNS(ctx context.Context, cfg *model.Config) (DNSCheck, error) {
	if err := cfg.Validate(); err != nil {
		return DNSCheck{}, err
	}
	routes := d.live.Load()
	udp := dnsUDPFallbackEndpoint(cfg.DNS)
	var runtime dnsCheckRuntime
	if cfg.DNS.Route == "connection" {
		runtime = d.snapshotDNSCheckRuntime(udp.IsValid())
		routes = runtime.routes
	}
	if err := CheckDNSProbeAccess(ctx, routes, cfg); err != nil {
		return DNSCheck{}, err
	}
	c := d.dnsConfig(cfg.DNS, routes)
	if cfg.DNS.Route == "connection" {
		id := cfg.DNS.Connection
		tag := dnsOutboundPrefix(routes, id) + id
		c.DialContext = d.scopedDNSDial(tag, func(context.Context) engine.Generation { return runtime.gen }, dnsVPNDialer(routes, cfg.DNS))
		if udp.IsValid() {
			return d.checkDNSWithUDPFallback(ctx, c, udp, tag, runtime), nil
		}
	}
	return resolveDNSCheck(ctx, c, udp.IsValid()), nil
}

// dnsCheckRuntime pairs the applied profiles with their exact engine instance
// and, for UDP fallback, the active policy and listener addresses.
type dnsCheckRuntime struct {
	routes              *model.Config
	gen                 engine.Generation
	policy              *domainGeneration
	listen, otherListen string
}

// snapshotDNSCheckRuntime captures a consistent view without holding the
// daemon lock during authorization or DNS transport work.
func (d *Daemon) snapshotDNSCheckRuntime(udp bool) dnsCheckRuntime {
	d.mu.Lock()
	defer d.mu.Unlock()
	runtime := dnsCheckRuntime{routes: d.cfg}
	if d.startupBlocked == nil && d.rollbackPending == nil && !d.dependenciesPending {
		runtime.gen = d.eng.Generation()
	}
	if !udp {
		return runtime
	}
	runtime.policy = d.domainGeneration.Load()
	// The draft has no socket. Use running inlets, including kernel-assigned ports.
	if d.dnsPolicy != nil && d.dns != nil {
		runtime.listen = d.dns.Addr()
	}
	runtime.otherListen = scopedDNSListen(runtime.routes)
	if d.dnsScoped != nil {
		runtime.otherListen = d.dnsScoped.Addr()
	}
	return runtime
}

// checkDNSWithUDPFallback binds fallback to the captured policy and core.
func (d *Daemon) checkDNSWithUDPFallback(ctx context.Context, c dnsfront.Config, udp netip.AddrPort, tag string, runtime dnsCheckRuntime) DNSCheck {
	c.UDPFallback = udp
	c.UDPFallbackLocal = engine.LocalDelivery
	c.Admission = &d.dnsAdmission
	if runtime.listen != "" {
		c.Listen = runtime.listen
	}
	c.UDPFallbackOtherListen = runtime.otherListen
	gen := runtime.gen
	c.AllowUDPFallback = func(context.Context) bool {
		return gen != (engine.Generation{}) && gen == d.eng.Generation() &&
			runtime.policy == d.domainGeneration.Load()
	}
	ctx, cancel := domainQueryContext(ctx, runtime.policy, gen)
	defer cancel()
	if _, coreCtx, _ := gen.DNSOutbound(tag); coreCtx != nil {
		coreBound, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(coreCtx, cancel)
		defer stop()
		ctx = coreBound
	}
	return resolveDNSCheck(ctx, c, true)
}

// resolveDNSCheck owns the short-lived resolver and reports the winning route.
func resolveDNSCheck(ctx context.Context, c dnsfront.Config, clientPolicy bool) DNSCheck {
	route := ""
	c.OnRoute = func(r string) { route = r }
	s := dnsfront.New(c)
	defer s.CloseIdle()
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	start := time.Now()
	var r *dns.Msg
	if clientPolicy {
		r = s.Resolve(ctx, q)
	} else {
		r, _ = s.ResolveRaw(ctx, q)
	}
	check := DNSCheck{RCode: r.Rcode, Latency: time.Since(start).Milliseconds(), Route: route}
	if r.Rcode != dns.RcodeSuccess {
		check.Error = dns.RcodeToString[r.Rcode]
	}
	return check
}

// recordUDPFallbackAttempt opens one audit episode even if the resolver never answers.
func (d *Daemon) recordUDPFallbackAttempt(epoch uint64) {
	d.featureMu.Lock()
	if epoch != d.dnsStatusEpoch {
		d.featureMu.Unlock()
		return
	}
	first := !d.dnsUDPAttempted
	d.dnsUDPAttempted = true
	d.featureMu.Unlock()
	if first {
		d.audit("dns", "Unencrypted DNS fallback attempted", "dns", "warn", "Neither encrypted DNS route responded")
	}
}

// retireDNSStatus rejects late protected lookups on a closed resolver. The
// optional UDP route and episode are per-policy, unlike lifetime counters.
func (d *Daemon) retireDNSStatus(udp bool) {
	d.featureMu.Lock()
	d.dnsStatusEpoch++
	if udp {
		d.dnsUDPAttempted = false
		d.dnsInfo.Route, d.dnsInfo.Checked = "", time.Time{}
	}
	d.featureMu.Unlock()
}

// recordDNSRoute counts successful fallbacks and journals the return to encrypted DNS.
func (d *Daemon) recordDNSRoute(epoch uint64, route string) {
	d.featureMu.Lock()
	if epoch != d.dnsStatusEpoch {
		d.featureMu.Unlock()
		return
	}
	prev := d.dnsInfo.Route
	d.dnsInfo.Route = route
	d.dnsInfo.Checked = time.Now()
	directFallback := route == "direct-fallback"
	if directFallback || route == "udp-fallback" {
		d.dnsInfo.Fallbacks++
	}
	encryptedRecovered := d.dnsUDPAttempted && (directFallback || strings.HasPrefix(route, "connection:"))
	if encryptedRecovered {
		d.dnsUDPAttempted = false
	}
	d.featureMu.Unlock()
	d.auditDNSRouteTransition(prev, route, encryptedRecovered)
}

// auditDNSRouteTransition gives encrypted recovery priority over route-change diagnostics.
func (d *Daemon) auditDNSRouteTransition(prev, route string, encryptedRecovered bool) {
	switch {
	case encryptedRecovered:
		d.audit("dns", "Encrypted DNS restored", "dns", "ok", "An encrypted DNS route responded")
	case prev == route:
		return
	case route == "direct-fallback":
		d.audit("dns", "Direct DNS fallback", "dns", "warn", "DNS tunnel did not respond: requests went directly to the encrypted resolver")
	case prev == "direct-fallback" && route != "udp-fallback":
		d.audit("dns", "Restore selected DNS route", "dns", "ok", route)
	}
}

// recordDNSBlock counts and journals a blocked client DNS request.
func (d *Daemon) recordDNSBlock(name, client, source string) {
	clientName := d.clientName(M.ParseSocksaddr(client).Addr)
	d.featureMu.Lock()
	d.dnsInfo.Blocked++
	d.featureMu.Unlock()
	d.journals[journal.Routes].Add(journal.Entry{
		Host:       stats.HostOf(adapter.InboundContext{Domain: name}),
		Client:     client,
		ClientName: clientName,
		Network:    "dns",
		Outbound:   "block",
		Source:     source,
		Rule:       "DNS: " + source,
	})
}
