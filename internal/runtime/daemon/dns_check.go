package daemon

import (
	"context"
	"net/netip"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
)

// DNSCheck reports a single resolver probe with latency in milliseconds.
type DNSCheck struct {
	RCode   int    `json:"rcode"`
	Latency int64  `json:"latency_ms"`
	Route   string `json:"route"`
	Error   string `json:"error,omitempty"`
	Demo    bool   `json:"demo,omitempty"`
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
	if !d.apply.isStartupBlockedLocked() && d.apply.rollbackPendingLocked() == nil && !d.dependenciesPending {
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
