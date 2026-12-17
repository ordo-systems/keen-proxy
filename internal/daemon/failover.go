package daemon

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

// health tracks probe results and consecutive status duration for one connection.
type health struct {
	ok      bool
	known   bool
	unknown bool      // latest probe was inconclusive (for example, probe DNS failed)
	since   time.Time // start of the current uninterrupted confirmed success or failure period
	checked time.Time
	latency time.Duration
	err     string
	// probeErr records the latest inconclusive probe diagnostic separately from
	// the last confirmed health result.
	probeErr     string
	probeChecked time.Time
}

// record updates the latest confirmed result, restarting the duration on status
// changes or after an inconclusive period so unknown time never satisfies
// failover hysteresis.
func (h *health) record(ok bool, latency time.Duration, err string, now time.Time) {
	if !h.known || h.unknown || h.ok != ok {
		h.since = now
	}
	h.known, h.ok, h.unknown, h.checked, h.latency, h.err = true, ok, false, now, latency, err
	h.probeErr, h.probeChecked = "", time.Time{}
}

// recordUnknown marks the latest probe cycle as inconclusive without altering
// the last confirmed health result.
func (h *health) recordUnknown(err string, now time.Time) {
	h.unknown = true
	h.probeErr = err
	h.probeChecked = now
}

// healthy reports a confirmed responsive connection.
func (h *health) healthy() bool {
	return h != nil && h.known && !h.unknown && h.ok
}

// down reports sustained confirmed failure for downAfter; untested and unknown
// connections remain usable.
func (h *health) down(now time.Time, downAfter time.Duration) bool {
	return h != nil && h.known && !h.unknown && !h.ok && now.Sub(h.since) >= downAfter
}

// pick applies failover hysteresis. A usable active member yields to a higher
// priority only after upAfter of confirmed success. Once active has failed for
// downAfter, choose the first currently responsive member; keep active if none
// respond.
func pick(chain []string, cur string, hs map[string]*health, now time.Time, downAfter, upAfter time.Duration) string {
	if len(chain) == 0 {
		return model.TargetBlock
	}
	ci := 0
	for i, m := range slices.Backward(chain) {
		if m == cur {
			ci = i
			break
		}
	}
	cur = chain[ci]
	if cur != model.TargetDirect && hs[cur].down(now, downAfter) {
		return pickResponsiveFallback(chain, cur, hs)
	}
	return pickRecoveredFallback(chain[:ci], cur, hs, now, upAfter)
}

// pickRecoveredFallback considers only members above the usable active member.
func pickRecoveredFallback(higher []string, cur string, hs map[string]*health, now time.Time, upAfter time.Duration) string {
	for _, m := range higher {
		if h := hs[m]; m == model.TargetDirect || (h.healthy() && now.Sub(h.since) >= upAfter) {
			return m
		}
	}
	return cur
}

// pickResponsiveFallback searches the whole chain once active is confirmed
// down. The failed active member cannot qualify as responsive.
func pickResponsiveFallback(chain []string, cur string, hs map[string]*health) string {
	for _, m := range chain {
		if m == model.TargetDirect || hs[m].healthy() {
			return m
		}
	}
	return cur
}

// runFailover probes chain members and switches selectors until ctx is canceled.
func (d *Daemon) runFailover(ctx context.Context) {
	for {
		d.mu.Lock()
		f := d.cfg.Failover
		members := probeMembers(d.cfg)
		generation, resolver := d.eng.Generation(), d.dns
		targetGeneration := d.probeTargetGeneration
		d.mu.Unlock()

		if len(members) > 0 {
			results := d.probeAll(ctx, members, f, targetGeneration)
			d.mu.Lock()
			// A concurrent Apply can change what the completed cycle measured,
			// even when the engine and resolver did not restart.
			if d.eng.Generation() == generation && d.dns == resolver && d.probeTargetGeneration == targetGeneration {
				d.commitProbeResultsLocked(results, time.Now())
			}
			d.mu.Unlock()
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(f.Interval) * time.Second):
		}
	}
}

// commitProbeResultsLocked updates health and selects from the same probe cycle.
func (d *Daemon) commitProbeResultsLocked(results map[string]probeResult, now time.Time) {
	recovering := false
	for id, r := range results {
		if !connectionEnabled(d.cfg, id) {
			continue
		}
		h := d.health[id]
		if h == nil {
			h = &health{}
			d.health[id] = h
		}
		if r.unknown {
			h.recordUnknown(errText(r.err), now)
		} else {
			h.record(r.err == nil, r.latency, errText(r.err), now)
		}
		recovering = recovering || r.recovery != recoveryNone
	}
	if recovering {
		d.switchDNSRecoveryLocked(results, now)
		return
	}
	d.switchLocked(now)
	d.observeCommittedProbeFailureLocked(results, now)
}

// observeCommittedProbeFailureLocked seeds recovery for the DNS exit selected
// by this cycle, not the exit that was active when the probes began.
func (d *Daemon) observeCommittedProbeFailureLocked(results map[string]probeResult, now time.Time) {
	_, chain := d.dnsRecoveryChainLocked()
	if len(chain) >= 2 {
		if r, ok := results[chain[0]]; ok && !r.unknown && r.err != nil {
			d.dnsRecovery.observeFailure(chain[0], now)
			return
		}
	}
	d.dnsRecovery = dnsRecovery{}
}

// dnsRecovery times only confirmed failures of the active VPN during recovery.
// It must never enter global health or count toward a switch to Direct.
type dnsRecovery struct {
	active string
	since  time.Time
}

func (r *dnsRecovery) observeFailure(active string, now time.Time) {
	if r.active != active {
		*r = dnsRecovery{active: active, since: now}
	}
}

func dnsRecoveryVPN(cfg *model.Config, id string) bool {
	return id != model.TargetDirect && id != model.TargetBlock && connectionEnabled(cfg, id)
}

// dnsRecoveryChainLocked puts the active DNS exit first, followed by eligible
// recovery targets. Never expand a manual order to the whole provider feed.
func (d *Daemon) dnsRecoveryChainLocked() (compile.FailoverChain, []string) {
	if d.cfg == nil || d.cfg.DNS.Route != "connection" || d.rollbackPending != nil || d.dependenciesPending {
		return compile.FailoverChain{}, nil
	}
	return d.dnsRecoveryForConnectionLocked(d.cfg.DNS.Connection)
}

// dnsRecoveryForConnectionLocked tries the regular chain first. A regular
// backup can recover only via members below it in the configured order.
func (d *Daemon) dnsRecoveryForConnectionLocked(target string) (compile.FailoverChain, []string) {
	for _, fc := range d.chains {
		if fc.ID != target || len(fc.Chain) < 2 {
			continue
		}
		active := d.active[fc.ID]
		if active == "" {
			active = fc.Chain[0]
		}
		if i := index(fc.Chain, active); i >= 0 && dnsRecoveryVPN(d.cfg, active) {
			return fc, fc.Chain[i:]
		}
	}
	return d.manualDNSRecoveryChainLocked(target)
}

// manualDNSRecoveryChainLocked allows a failed backup to recover via a higher
// priority member without changing the configured manual order.
func (d *Daemon) manualDNSRecoveryChainLocked(target string) (compile.FailoverChain, []string) {
	for _, sc := range d.subChains {
		if sc.ID != target || len(sc.ManualOrder) < 2 {
			continue
		}
		active := d.active[sc.ID]
		i := index(sc.ManualOrder, active)
		if i < 0 || !dnsRecoveryVPN(d.cfg, active) {
			break
		}
		order := sc.ManualOrder
		if i > 0 {
			order = slices.Clone(order)
			copy(order[1:i+1], order[:i])
			order[0] = active
		}
		return compile.FailoverChain{ID: sc.ID, Tag: sc.Tag, Chain: order}, order
	}
	return compile.FailoverChain{}, nil
}

func (d *Daemon) switchDNSRecoveryLocked(results map[string]probeResult, now time.Time) {
	d.reconcileFailoverLocked()
	fc, chain := d.dnsRecoveryChainLocked()
	if len(chain) < 2 || results[chain[0]].recovery != recoveryFailed {
		d.dnsRecovery = dnsRecovery{}
		return
	}
	cur := chain[0]
	for _, next := range chain[1:] {
		if !dnsRecoveryVPN(d.cfg, next) || results[next].recovery != recoveryReached {
			continue
		}
		d.dnsRecovery.observeFailure(cur, now)
		if now.Sub(d.dnsRecovery.since) < time.Duration(d.cfg.Failover.DownAfter)*time.Second {
			return
		}
		if !d.switchFailoverSelectorsLocked(fc, cur, next) {
			return
		}
		d.active[fc.ID] = next
		d.allDown[fc.ID] = false
		d.dnsRecovery = dnsRecovery{}
		d.log.Warn("protected DNS is unavailable, switching to reachable fallback", "connection", fc.ID, "from", cur, "to", next)
		d.audit("watchdog", "Switch to fallback", fc.ID, "warn",
			fmt.Sprintf("Protected DNS unavailable via %s; traffic via %s", d.connName(cur), d.connName(next)))
		return
	}
	// No backup confirmed reachability: the old address could simply be dead.
	d.dnsRecovery = dnsRecovery{}
}

// probeMembers includes standalone profiles so UI health does not depend on failover.
func probeMembers(cfg *model.Config) []string {
	ids := make([]string, 0, len(cfg.Connections))
	for _, c := range cfg.Connections {
		if !c.Disabled && !cfg.FeedDisabled(c.Subscription) {
			ids = append(ids, c.ID)
		}
	}
	return ids
}

func connectionEnabled(cfg *model.Config, id string) bool {
	if cfg != nil {
		for _, cn := range cfg.Connections {
			if cn.ID == id {
				return !cn.Disabled && !cfg.FeedDisabled(cn.Subscription)
			}
		}
	}
	return false
}

// probeResult carries one HTTP probe outcome back to serialized health updates.
type probeResult struct {
	latency  time.Duration
	err      error
	unknown  bool
	recovery recoveryEvidence
}

type recoveryEvidence uint8

const (
	recoveryNone recoveryEvidence = iota
	recoveryFailed
	recoveryReached
)

// probeDNSError marks an inconclusive probe cycle caused by DNS resolution
// failure rather than an outbound connectivity failure.
type probeDNSError struct {
	host  string
	cause error
}

func (e *probeDNSError) Error() string {
	return fmt.Sprintf("probe address %s did not resolve: %v", e.host, e.cause)
}

func (e *probeDNSError) Unwrap() error { return e.cause }

// probeTarget is a parsed and address-resolved HTTP probe destination shared
// across all outbound checks in a single probeAll cycle.
type probeTarget struct {
	rawURL     string
	host       string
	addr       probeAddress
	port       uint16
	generation uint64
	recovery   bool
}

// probeAddress is one protected DNS answer. Ordinary reuse requires a positive
// unexpired TTL and the same resolver; only DNS-chain recovery can go beyond it.
type probeAddress struct {
	name     string
	ip       netip.Addr
	resolver *dnsfront.Server
	expires  time.Time
}

// probeAll resolves a named probe target once per cycle under its own bounded
// DNS deadline, then probes members concurrently so each outbound check gets a
// fresh probe deadline.
func (d *Daemon) probeAll(ctx context.Context, ids []string, f model.Failover, targetGeneration uint64) map[string]probeResult {
	timeout := min(10*time.Second, max(3*time.Second, time.Duration(f.Interval)*time.Second))
	return d.probeAllWithTimeouts(ctx, ids, f.URL, targetGeneration, timeout, timeout)
}

func (d *Daemon) probeAllWithTimeouts(ctx context.Context, ids []string, rawURL string, targetGeneration uint64, dnsTimeout, probeTimeout time.Duration) map[string]probeResult {
	out := make(map[string]probeResult, len(ids))
	if len(ids) == 0 {
		return out
	}
	dnsCtx, dnsCancel := context.WithTimeout(ctx, dnsTimeout)
	target, err := d.resolveProbeTarget(dnsCtx, rawURL, targetGeneration)
	dnsCancel()
	recovering := err != nil
	if err != nil {
		var dnsErr *probeDNSError
		unknown := errors.As(err, &dnsErr)
		for _, id := range ids {
			out[id] = probeResult{err: err, unknown: unknown}
		}
		if !unknown || ctx.Err() != nil {
			return out
		}
		target, ids = d.recoveryProbeTarget(target, ids)
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pctx, cancel := context.WithTimeout(ctx, probeTimeout)
			defer cancel()
			lat, err := d.probeTarget(pctx, id, target)
			var dnsErr *probeDNSError
			mu.Lock()
			if recovering {
				// Keep DNS failure unknown for general selection and status.
				r := out[id]
				if err == nil {
					r.recovery = recoveryReached
				} else if !errors.As(err, &dnsErr) {
					r.recovery = recoveryFailed
				}
				out[id] = r
			} else {
				out[id] = probeResult{latency: lat, err: err, unknown: errors.As(err, &dnsErr)}
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

// recoveryProbeTarget admits stale dials only on the active DNS VPN and its
// configured VPN backups, with the current target generation and resolver.
func (d *Daemon) recoveryProbeTarget(target probeTarget, ids []string) (probeTarget, []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if target.generation != d.probeTargetGeneration || target.addr.resolver == nil || target.addr.resolver != d.dns ||
		d.probeAddr.name != dns.CanonicalName(target.host) || !d.probeAddr.ip.IsValid() {
		return target, nil
	}
	members := d.recoveryProbeMembersLocked(ids)
	if len(members) < 2 {
		return target, nil
	}
	// The error path contributes the current resolver but no expiry. Do not
	// renew the answer or turn this into an ordinary DNS cache hit.
	target.addr.ip = d.probeAddr.ip
	target.recovery = true
	return target, members
}

// recoveryProbeMembersLocked filters the configured order to VPNs probed this cycle.
func (d *Daemon) recoveryProbeMembersLocked(ids []string) []string {
	_, chain := d.dnsRecoveryChainLocked()
	if len(chain) < 2 || !slices.Contains(ids, chain[0]) {
		return nil
	}
	members := []string{chain[0]}
	for _, id := range chain[1:] {
		if dnsRecoveryVPN(d.cfg, id) && slices.Contains(ids, id) {
			members = append(members, id)
		}
	}
	return members
}

func sameDNSQuestion(a, b dns.Question) bool {
	return a.Qtype == b.Qtype && a.Qclass == b.Qclass &&
		strings.EqualFold(dns.CanonicalName(a.Name), dns.CanonicalName(b.Name))
}

// resolveProbeHost tries protected DNS first. A failed lookup may reuse the
// current answer only while its DNS lifetime and resolver generation still hold.
func (d *Daemon) resolveProbeHost(ctx context.Context, host string, targetGeneration uint64) (probeAddress, error) {
	name := dns.CanonicalName(host)
	d.mu.Lock()
	if d.probeTargetGeneration != targetGeneration {
		d.mu.Unlock()
		return probeAddress{}, &probeDNSError{host: host, cause: errors.New("probe target changed")}
	}
	resolver := d.dns
	if d.probeAddr.name != name {
		d.probeAddr = probeAddress{}
	}
	d.mu.Unlock()
	if resolver == nil {
		return probeAddress{}, &probeDNSError{host: host, cause: errors.New("protected DNS is not running")}
	}

	ip, expires, err := protectedProbeAnswer(ctx, resolver, name)
	addr := probeAddress{name: name, ip: ip, resolver: resolver, expires: expires}
	return d.finishProbeHostLookup(host, targetGeneration, addr, err)
}

// finishProbeHostLookup checks that the lookup still owns the current DNS slot
// before changing or reusing its retained answer.
func (d *Daemon) finishProbeHostLookup(host string, targetGeneration uint64, addr probeAddress, err error) (probeAddress, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	if d.probeTargetGeneration != targetGeneration {
		return probeAddress{}, &probeDNSError{host: host, cause: errors.New("probe target changed")}
	}
	if d.dns != addr.resolver {
		return probeAddress{}, &probeDNSError{host: host, cause: errors.New("protected DNS resolver changed during lookup")}
	}
	if err != nil {
		if cached := d.probeAddr; cached.name == addr.name && cached.resolver == addr.resolver {
			if now.Before(cached.expires) {
				return cached, nil
			}
		}
		return probeAddress{resolver: addr.resolver}, &probeDNSError{host: host, cause: err}
	}

	// A new reply supersedes the last address even if only recovery can use it.
	d.probeAddr = addr
	if !addr.expires.IsZero() && !now.Before(addr.expires) {
		return probeAddress{resolver: addr.resolver}, &probeDNSError{host: host, cause: errors.New("protected DNS answer expired")}
	}
	return addr, nil
}

// protectedProbeAnswer keeps the upstream receipt time, not the end of DNS
// processing, as the origin of the answer lifetime.
func protectedProbeAnswer(ctx context.Context, resolver *dnsfront.Server, name string) (netip.Addr, time.Time, error) {
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	r, receivedAt := resolver.ResolveProtected(ctx, q)
	if err := context.Cause(ctx); err != nil {
		return netip.Addr{}, time.Time{}, err
	}
	if !usableProtectedProbeReply(q, r, receivedAt) {
		rcode := "no reply"
		if r != nil {
			rcode = dns.RcodeToString[r.Rcode]
		}
		return netip.Addr{}, time.Time{}, fmt.Errorf("protected DNS returned %s", rcode)
	}
	ip, ttl := probeAnswerIP(q.Question[0], r.Answer)
	if !ip.IsValid() {
		return netip.Addr{}, time.Time{}, errors.New("protected DNS returned no IPv4 addresses")
	}
	var expires time.Time
	if ttl > 0 {
		expires = receivedAt.Add(time.Duration(ttl) * time.Second)
	}
	return ip, expires, nil
}

// usableProtectedProbeReply admits only a matching, complete upstream reply
// with a receipt time that can anchor its lifetime.
func usableProtectedProbeReply(q, r *dns.Msg, receivedAt time.Time) bool {
	return r != nil &&
		!receivedAt.IsZero() &&
		r.Rcode == dns.RcodeSuccess &&
		!r.Truncated &&
		len(r.Question) == 1 &&
		sameDNSQuestion(r.Question[0], q.Question[0])
}

// probeAnswerIP follows only the question's CNAME chain, taking the shortest
// lifetime from its aliases and A records (including transaction-only TTL zero).
func probeAnswerIP(q dns.Question, answer []dns.RR) (netip.Addr, uint32) {
	name, ttl := q.Name, ^uint32(0)
	for range min(len(answer)+1, 16) {
		var ip netip.Addr
		var alias string
		for _, rr := range answer {
			h := rr.Header()
			if h.Class != q.Qclass || !strings.EqualFold(name, h.Name) {
				continue
			}
			switch rr := rr.(type) {
			case *dns.CNAME:
				alias = rr.Target
				ttl = min(ttl, h.Ttl)
			case *dns.A:
				if v4 := rr.A.To4(); v4 != nil {
					if !ip.IsValid() {
						ip = netip.AddrFrom4([4]byte(v4))
					}
					ttl = min(ttl, h.Ttl)
				}
			}
		}
		if alias == "" {
			return ip, ttl
		}
		name = alias
	}
	return netip.Addr{}, 0
}

// resolveProbeTarget parses rawURL and resolves a named host once for the cycle.
func (d *Daemon) resolveProbeTarget(ctx context.Context, rawURL string, generation uint64) (probeTarget, error) {
	u, port, err := model.ParseProbeURL(rawURL)
	if err != nil {
		return probeTarget{}, err
	}
	host := u.Hostname()
	ip, err := netip.ParseAddr(host)
	addr := probeAddress{ip: ip.Unmap()}
	if err != nil {
		addr, err = d.resolveProbeHost(ctx, host, generation)
	} else {
		d.mu.Lock()
		if d.probeTargetGeneration != generation {
			d.mu.Unlock()
			return probeTarget{}, &probeDNSError{host: host, cause: errors.New("probe target changed")}
		}
		d.probeAddr = probeAddress{}
		d.mu.Unlock()
	}
	return probeTarget{rawURL: rawURL, host: host, addr: addr, port: port, generation: generation}, err
}

// probe sends one HTTP request through a connection; any response proves
// reachability, regardless of content. It resolves a named probe host through
// the configured protected DNS path because a WireGuard outbound may lack a
// sing-box DNS resolver, and never falls back to the system resolver.
func (d *Daemon) probe(ctx context.Context, id, rawURL string) (time.Duration, error) {
	if !connectionEnabled(d.live.Load(), id) {
		return 0, fmt.Errorf("connection is not running")
	}
	if _, _, ok := d.eng.Outbound(id); !ok {
		return 0, fmt.Errorf("connection is not running")
	}
	d.mu.Lock()
	targetGeneration := d.probeTargetGeneration
	d.mu.Unlock()
	target, err := d.resolveProbeTarget(ctx, rawURL, targetGeneration)
	if err != nil {
		return 0, err
	}
	return d.probeTarget(ctx, id, target)
}

func (d *Daemon) probeTarget(ctx context.Context, id string, target probeTarget) (time.Duration, error) {
	cfg := d.live.Load()
	if !connectionEnabled(cfg, id) {
		return 0, fmt.Errorf("connection is not running")
	}
	out, engCtx, ok := d.eng.Outbound(id)
	if !ok {
		return 0, fmt.Errorf("connection is not running")
	}
	// sing-box outbounds need the engine context; cancellation follows our ctx.
	dctx, cancel := context.WithCancel(engCtx)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()

	// Fence replacement for all probes and expiry for ordinary answers, even
	// if the outbound queued after the cycle resolved its target.
	d.mu.Lock()
	targetChanged := target.generation != d.probeTargetGeneration
	resolverChanged := target.addr.resolver != nil && target.addr.resolver != d.dns
	expired := !target.addr.expires.IsZero() && !time.Now().Before(target.addr.expires)
	d.mu.Unlock()
	if targetChanged {
		return 0, &probeDNSError{host: target.host, cause: errors.New("probe target changed")}
	}
	if resolverChanged {
		return 0, &probeDNSError{host: target.host, cause: errors.New("protected DNS resolver changed before probe")}
	}
	if expired {
		return 0, &probeDNSError{host: target.host, cause: errors.New("protected DNS answer expired")}
	}
	start := time.Now()
	var conn net.Conn
	var err error
	if target.recovery && findDNSProfile(cfg, id).RouterCarrierInterface() != "" {
		// Stale evidence cannot use a router carrier unless the actual socket
		// is bound to a currently verified outbound VPN.
		conn, err = dnsVPNDialer(cfg, cfg.DNS)(dctx, "tcp", netip.AddrPortFrom(target.addr.ip, target.port).String(), id)
	} else {
		conn, err = out.DialContext(dctx, "tcp", M.SocksaddrFrom(target.addr.ip, target.port))
	}
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	client := http.Client{
		Transport: &http.Transport{
			DialContext:       func(context.Context, string, string) (net.Conn, error) { return conn, nil },
			DisableKeepAlives: true,
			// Probe reachability only: root certificates may be absent,
			// and the request carries no secrets.
			TLSClientConfig: &tls.Config{ServerName: target.host, InsecureSkipVerify: true},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target.rawURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		// net/http wraps transport errors with the full probe URL, including its query.
		if cause := errors.Unwrap(err); cause != nil {
			err = cause
		}
		return 0, err
	}
	resp.Body.Close()
	return time.Since(start), nil
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// switchLocked selects each chain's active member and updates selectors under d.mu.
func (d *Daemon) switchLocked(now time.Time) {
	d.reconcileFailoverLocked()
	f := d.cfg.Failover
	downAfter := time.Duration(f.DownAfter) * time.Second
	upAfter := time.Duration(f.UpAfter) * time.Second
	for _, fc := range d.chains {
		cur := d.active[fc.ID]
		if cur == "" {
			cur = fc.Chain[0]
		}
		next := pick(fc.Chain, cur, d.health, now, downAfter, upAfter)
		if next == cur {
			if cur != model.TargetDirect && d.health[cur].down(now, downAfter) && !d.allDown[fc.ID] {
				d.allDown[fc.ID] = true
				d.log.Error("no connection in the chain is available", "connection", fc.ID)
				d.audit("watchdog", "No working connection", fc.ID, "error",
					fmt.Sprintf("none of %s is available — traffic remains on «%s»", d.chainNames(fc.Chain), d.connName(cur)))
			}
			continue
		}
		if !d.switchFailoverSelectorsLocked(fc, cur, next) {
			continue
		}
		d.active[fc.ID] = next
		d.allDown[fc.ID] = false
		d.reportFailoverSwitchLocked(fc, cur, next, now)
	}
	d.switchSubscriptionsLocked(now)
}

// reportFailoverSwitchLocked reports a committed transition using the original
// chain priority and the corresponding confirmed health duration.
func (d *Daemon) reportFailoverSwitchLocked(fc compile.FailoverChain, cur, next string, now time.Time) {
	if index(fc.Chain, next) > index(fc.Chain, cur) {
		h := d.health[cur]
		d.log.Warn("connection is unavailable, switching to fallback", "connection", fc.ID, "from", cur, "to", next, "err", h.err)
		d.audit("watchdog", "Switch to fallback", fc.ID, "warn",
			fmt.Sprintf("«%s» unavailable for %s (%s) — traffic via «%s»", d.connName(cur), roundDur(now.Sub(h.since)), h.err, d.connName(next)))
		return
	}
	d.log.Info("connection is available again, switching back", "connection", fc.ID, "from", cur, "to", next)
	action := "Return to primary"
	if next != fc.ID {
		action = "Return to higher priority"
	}
	d.audit("watchdog", action, fc.ID, "ok",
		fmt.Sprintf("«%s» available again for %s — traffic via it instead of «%s»", d.connName(next), roundDur(now.Sub(d.health[next].since)), d.connName(cur)))
}

var errFailoverRollback = errors.New("cannot restore selector")

// switchFailoverSelectorsLocked remembers uncertain selector state without
// changing the chain's logical member on a failed switch.
func (d *Daemon) switchFailoverSelectorsLocked(fc compile.FailoverChain, cur, next string) bool {
	if err := selectFailover(d.eng.Select, fc, cur, next); err != nil {
		failed := errors.Is(err, errFailoverRollback)
		if failed {
			if d.failoverErrors == nil {
				d.failoverErrors = make(map[string]error)
			}
			d.failoverErrors[fc.ID] = err
		}
		d.log.Error("selector did not switch", "connection", fc.ID, "to", next, "rollback_failed", failed, "err", err)
		return false
	}
	if !d.dependenciesPending && d.rollbackPending == nil {
		delete(d.failoverErrors, fc.ID)
	}
	return true
}

// reconcileFailoverLocked retries every selector for a degraded chain, even
// when the next probe does not call for a logical switch. A pending
// configuration rollback or publication may describe a different core.
func (d *Daemon) reconcileFailoverLocked() {
	if len(d.failoverErrors) == 0 || d.dependenciesPending || d.rollbackPending != nil {
		return
	}
	for _, fc := range d.chains {
		if d.failoverErrors[fc.ID] != nil && d.restoreDegradedFailoverLocked(fc) {
			delete(d.failoverErrors, fc.ID)
		}
	}
}

// restoreDegradedFailoverLocked retries all bound selectors followed by the
// shared selector, without abandoning the remaining repairs on rejection.
func (d *Daemon) restoreDegradedFailoverLocked(fc compile.FailoverChain) bool {
	cur := d.active[fc.ID]
	if cur == "" {
		cur = fc.Chain[0]
	}
	restored := true
	for _, variant := range fc.BoundDirect {
		if !d.eng.Select(variant.Tag, failoverMember(variant, cur)) {
			restored = false
		}
	}
	return d.eng.Select(fc.Tag, cur) && restored
}

func failoverMember(variant compile.BoundDirectSelector, id string) string {
	if id == model.TargetDirect {
		return variant.Direct
	}
	return id
}

// selectFailover switches the shared selector and its bound policy selectors
// using the same logical member. Roll back changes already made if the live
// engine unexpectedly lacks a selector or member.
func selectFailover(sel func(group, tag string) bool, fc compile.FailoverChain, cur, next string) error {
	rollback := func(selected int, failed string) error {
		err := fmt.Errorf("cannot switch selector %q", failed)
		for _, variant := range fc.BoundDirect[:selected] {
			if !sel(variant.Tag, failoverMember(variant, cur)) {
				err = errors.Join(err, fmt.Errorf("%w %q", errFailoverRollback, variant.Tag))
			}
		}
		return err
	}
	for i, variant := range fc.BoundDirect {
		if !sel(variant.Tag, failoverMember(variant, next)) {
			return rollback(i, variant.Tag)
		}
	}
	if sel(fc.Tag, next) {
		return nil
	}
	return rollback(len(fc.BoundDirect), fc.Tag)
}

// reselectLocked updates selections after an unchanged-core Apply or discards
// stale state after stopping the core. Requires d.mu.
func (d *Daemon) reselectLocked() error {
	return d.reselectWith(d.eng.Select)
}

// reselectBeforeAdmission first seeds the new core's bound chains. A failure
// must leave the previous logical selections intact for configuration rollback.
func (d *Daemon) reselectBeforeAdmission(sel func(group, tag string) bool) error {
	for _, fc := range d.chains {
		if len(fc.BoundDirect) == 0 {
			continue
		}
		cur := d.active[fc.ID]
		if index(fc.Chain, cur) < 0 {
			cur = fc.Chain[0]
		}
		if err := selectFailover(sel, fc, fc.Chain[0], cur); err != nil {
			d.log.Error("selector did not restore", "connection", fc.ID, "to", cur, "rollback_failed", errors.Is(err, errFailoverRollback), "err", err)
			return fmt.Errorf("restore failover %q: %w", fc.ID, err)
		}
	}
	if err := d.reselectWith(sel); err != nil {
		return err
	}
	clear(d.failoverErrors)
	d.publishRouteMetadataLocked()
	return nil
}

// reselectWith reconciles unbound failover and subscriptions, then drops
// obsolete state. Bound chains have either been seeded before admission or
// still run in the unchanged core, so they need no new switch here. Requires d.mu.
func (d *Daemon) reselectWith(sel func(group, tag string) bool) error {
	keep := map[string]bool{}
	for _, fc := range d.chains {
		keep[fc.ID] = true
		d.restoreFailoverSelectionLocked(sel, fc)
	}
	for _, sc := range d.subChains {
		keep[sc.ID] = true
		cur := subscriptionRestoreMember(sc, d.active[sc.ID])
		// Select even when cur is the compiled default: after a runtime switch
		// to another member the engine keeps that selection across an Apply
		// with identical bytes, so skipping Select here would leave the live
		// selector on the old server while status reports the new one.
		if !sel(sc.Tag, cur) {
			return fmt.Errorf("restore subscription %q to member %q: selector rejected selection", sc.ID, cur)
		}
		d.active[sc.ID] = cur
	}
	for id := range d.active {
		if !keep[id] {
			delete(d.active, id)
			delete(d.allDown, id)
		}
	}
	d.pruneProbeHealthLocked()
	return nil
}

// restoreFailoverSelectionLocked retains a valid logical member when possible
// and falls back to the compiled default if the unbound selector rejects it.
func (d *Daemon) restoreFailoverSelectionLocked(sel func(group, tag string) bool, fc compile.FailoverChain) {
	cur := d.active[fc.ID]
	if !slices.Contains(fc.Chain, cur) {
		cur = fc.Chain[0]
		delete(d.allDown, fc.ID)
	}
	if len(fc.BoundDirect) == 0 && cur != fc.Chain[0] && !sel(fc.Tag, cur) {
		cur = fc.Chain[0]
	}
	d.active[fc.ID] = cur
}

// subscriptionRestoreMember keeps an allowed backup without evaluating probes
// from a potentially different target. The next probe cycle owns switching.
func subscriptionRestoreMember(sc compile.SubscriptionChain, cur string) string {
	if sc.Mode == model.SubscriptionManual {
		if !slices.Contains(sc.ManualOrder, cur) {
			return sc.DefaultMember()
		}
	} else if !slices.Contains(sc.Members, cur) {
		return sc.Members[0]
	}
	return cur
}

// pruneProbeHealthLocked discards history for removed and disabled exits.
func (d *Daemon) pruneProbeHealthLocked() {
	members := map[string]bool{}
	for _, cn := range d.cfg.Connections {
		if !cn.Disabled && !d.cfg.FeedDisabled(cn.Subscription) {
			members[cn.ID] = true
		}
	}
	for id := range d.health {
		if !members[id] {
			delete(d.health, id)
		}
	}
}

func index(chain []string, id string) int {
	for i, m := range chain {
		if m == id {
			return i
		}
	}
	return -1
}

func roundDur(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d s", int(d.Seconds()))
	}
	return fmt.Sprintf("%d min %d s", int(d.Minutes()), int(d.Seconds())%60)
}

func (d *Daemon) connName(id string) string {
	if id == model.TargetDirect {
		return "Direct"
	}
	for _, cn := range d.cfg.Connections {
		if cn.ID == id && cn.Name != "" {
			return cn.Name
		}
	}
	return id
}

func (d *Daemon) chainNames(chain []string) string {
	s := ""
	for i, m := range chain {
		if i > 0 {
			s += " → "
		}
		s += "«" + d.connName(m) + "»"
	}
	return s
}

// FailoverInfo exposes fallback chain selection to the UI.
type FailoverInfo struct {
	Active string   `json:"active"` // logical selection, not necessarily used by every selector when Error is set
	Chain  []string `json:"chain"`
	Error  string   `json:"error,omitempty"`
}

// ConnHealth exposes the latest HTTP reachability probe through a connection.
type ConnHealth struct {
	OK           bool      `json:"ok"`
	Unknown      bool      `json:"unknown,omitempty"`
	Checked      time.Time `json:"checked"`
	Since        time.Time `json:"since"` // start of the current health state
	Latency      int64     `json:"latency_ms"`
	Error        string    `json:"error,omitempty"`
	ProbeError   string    `json:"probe_error,omitempty"`
	ProbeChecked time.Time `json:"probe_checked,omitempty"`
}

// failoverInfoLocked snapshots chain choices and connection health while d.mu is held.
func (d *Daemon) failoverInfoLocked() (map[string]FailoverInfo, map[string]ConnHealth) {
	fo := map[string]FailoverInfo{}
	for _, fc := range d.chains {
		active := d.active[fc.ID]
		if active == "" {
			active = fc.Chain[0]
		}
		fo[fc.ID] = FailoverInfo{Active: active, Chain: fc.Chain, Error: errText(d.failoverErrors[fc.ID])}
	}
	hs := map[string]ConnHealth{}
	for _, c := range d.cfg.Connections {
		id := c.ID
		if c.Disabled {
			hs[id] = ConnHealth{Error: "connection is disabled"}
			continue
		}
		h := d.health[id]
		if h != nil && (h.known || h.unknown) {
			hs[id] = ConnHealth{
				OK:           h.ok,
				Unknown:      h.unknown,
				Checked:      h.checked,
				Since:        h.since,
				Latency:      h.latency.Milliseconds(),
				Error:        h.err,
				ProbeError:   h.probeErr,
				ProbeChecked: h.probeChecked,
			}
		}
	}
	return fo, hs
}
