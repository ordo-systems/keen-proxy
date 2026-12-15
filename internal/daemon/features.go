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
	var dctx context.Context
	var cancel context.CancelFunc
	if deadline, ok := ctx.Deadline(); ok {
		dctx, cancel = context.WithDeadline(engCtx, deadline)
	} else {
		dctx, cancel = context.WithCancel(engCtx)
	}
	stop := context.AfterFunc(ctx, cancel)
	var conn net.Conn
	var detach func()
	group, grouped := out.(adapter.OutboundGroup)
	nativeSelector := grouped && direct != nil && dnsSelectorCanDial(engCtx, group)
	if direct != nil {
		switch {
		case nativeSelector:
			// Native selector dialing registers the DNS socket as internal,
			// so a subscription switch retires it without touching client flows.
			conn, err = out.DialContext(dctx, network, M.ParseSocksaddrHostPort(host, uint16(p)))
		case leaf.Type() == "direct":
			conn, err = direct(dctx, network, address, leaf.Tag())
		default:
			// Dial exactly the checked leaf if reselection could bypass the guard.
			conn, err = leaf.DialContext(dctx, network, M.ParseSocksaddrHostPort(host, uint16(p)))
		}
		if err == nil && grouped {
			if !nativeSelector {
				detach = group.AttachConnection(conn)
			}
			if stats.Resolve(out) != leaf {
				_ = conn.Close()
				if detach != nil {
					detach()
				}
				err = fmt.Errorf("DNS connection %s changed during dial", id)
			}
		}
	} else {
		conn, err = out.DialContext(dctx, network, M.ParseSocksaddrHostPort(host, uint16(p)))
	}
	if err != nil {
		stop()
		cancel()
		return nil, err
	}
	closeOnEngineStop := context.AfterFunc(engCtx, func() { _ = conn.Close() })
	return &managedConn{Conn: conn, engineLifetime: engCtx, done: func() {
		closeOnEngineStop()
		if detach != nil {
			detach()
		}
		stop()
		cancel()
	}}, nil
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
	// Match the live route to the exact engine instance that owns its profile.
	// An Apply may replace that instance while a probe runs, but it may not
	// change which profile a probe dials.
	routes := d.live.Load()
	var gen engine.Generation
	var policyGen *domainGeneration
	var listen, otherListen string
	udp := dnsUDPFallbackEndpoint(cfg.DNS)
	if cfg.DNS.Route == "connection" {
		d.mu.Lock()
		routes = d.cfg
		if d.startupBlocked == nil && d.rollbackPending == nil && !d.dependenciesPending {
			gen = d.eng.Generation()
		}
		if udp.IsValid() {
			policyGen = d.domainGeneration.Load()
			// The draft has no socket; compare against the running inlets,
			// including ports assigned by the kernel, not the draft addresses.
			if d.dnsPolicy != nil && d.dns != nil {
				listen = d.dns.Addr()
			}
			otherListen = scopedDNSListen(routes)
			if d.dnsScoped != nil {
				otherListen = d.dnsScoped.Addr()
			}
		}
		d.mu.Unlock()
	}
	if err := CheckDNSProbeAccess(ctx, routes, cfg); err != nil {
		return DNSCheck{}, err
	}
	c := d.dnsConfig(cfg.DNS, routes)
	if cfg.DNS.Route == "connection" {
		id := cfg.DNS.Connection
		tag := dnsOutboundPrefix(routes, id) + id
		c.DialContext = d.scopedDNSDial(tag, func(context.Context) engine.Generation { return gen }, dnsVPNDialer(routes, cfg.DNS))
		if udp.IsValid() {
			c.UDPFallback = udp
			c.UDPFallbackLocal = engine.LocalDelivery
			c.Admission = &d.dnsAdmission
			if listen != "" {
				c.Listen = listen
			}
			c.UDPFallbackOtherListen = otherListen
			c.AllowUDPFallback = func(context.Context) bool {
				return gen != (engine.Generation{}) && gen == d.eng.Generation() &&
					policyGen == d.domainGeneration.Load()
			}
			policyCtx, cancel := domainQueryContext(ctx, policyGen, gen)
			defer cancel()
			ctx = policyCtx
			if _, coreCtx, _ := gen.DNSOutbound(tag); coreCtx != nil {
				coreBound, cancel := context.WithCancel(ctx)
				defer cancel()
				stop := context.AfterFunc(coreCtx, cancel)
				defer stop()
				ctx = coreBound
			}
		}
	}
	route := ""
	c.OnRoute = func(r string) { route = r }
	s := dnsfront.New(c)
	defer s.CloseIdle()
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	start := time.Now()
	var r *dns.Msg
	if udp.IsValid() {
		r = s.Resolve(ctx, q)
	} else {
		r, _ = s.ResolveRaw(ctx, q)
	}
	check := DNSCheck{RCode: r.Rcode, Latency: time.Since(start).Milliseconds(), Route: route}
	if r.Rcode != dns.RcodeSuccess {
		check.Error = dns.RcodeToString[r.Rcode]
	}
	return check, nil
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
	if route == "direct-fallback" || route == "udp-fallback" {
		d.dnsInfo.Fallbacks++
	}
	encryptedRecovered := d.dnsUDPAttempted && (route == "direct-fallback" || strings.HasPrefix(route, "connection:"))
	if encryptedRecovered {
		d.dnsUDPAttempted = false
	}
	d.featureMu.Unlock()
	if encryptedRecovered {
		d.audit("dns", "Encrypted DNS restored", "dns", "ok", "An encrypted DNS route responded")
		return
	}
	if prev != route && route == "direct-fallback" {
		d.audit("dns", "Direct DNS fallback", "dns", "warn", "DNS tunnel did not respond: requests went directly to the encrypted resolver")
	}
	if prev == "direct-fallback" && route != prev && route != "udp-fallback" {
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
