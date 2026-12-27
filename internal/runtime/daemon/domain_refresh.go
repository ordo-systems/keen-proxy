package daemon

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
)

// domainGeneration cancels in-flight refreshes when the applied configuration changes.
type domainGeneration struct {
	ctx    context.Context
	cancel context.CancelFunc
}

// resetDomainGeneration publishes a fresh refresh lifetime and cancels the previous one.
func (d *Daemon) resetDomainGeneration() {
	ctx, cancel := context.WithCancel(context.Background())
	old := d.domainGeneration.Swap(&domainGeneration{ctx, cancel})
	if old != nil {
		old.cancel()
	}
	if d.domains != nil {
		d.domains.ResetBackoff()
	}
}

// domainQueryContext cancels obsolete queries and pins every dial to the
// admitted engine even if cancellation has not propagated yet.
func domainQueryContext(ctx context.Context, g *domainGeneration, core engine.Generation) (context.Context, context.CancelFunc) {
	ctx = context.WithValue(ctx, dnsQueryGenerationKey{}, core)
	if g == nil {
		return ctx, func() {}
	}
	cctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(g.ctx, cancel)
	return cctx, func() {
		stop()
		cancel()
	}
}

// queryDomain performs one lookup without touching the cache. The receipt time
// is the winning upstream exchange time, captured before any caller lock, so a
// reply held behind d.mu keeps the lifetime measured from the wire; synthetic
// failures use the local failure time. DNS failures are returned for the
// caller to record; cancellation is not a DNS failure.
func queryDomain(ctx context.Context, resolver *dnsfront.Server, name string) (*dns.Msg, string, time.Time) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeA)
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, receivedAt := resolver.ResolveRaw(qctx, q)
	if receivedAt.IsZero() {
		receivedAt = time.Now()
	}
	if qctx.Err() != nil {
		if ctx.Err() != nil {
			return nil, "", receivedAt
		}
		return nil, "DNS: timeout", receivedAt
	}
	if resp.Rcode != dns.RcodeSuccess || resp.Truncated {
		return nil, "DNS: " + dns.RcodeToString[resp.Rcode], receivedAt
	}
	return resp, "", receivedAt
}

// commitDomain records an answer only while its configuration generation is
// still current, so an in-flight lookup cannot overwrite a newer generation.
// TTLs are committed against the receipt time, not the time the lock was won.
// Applied short-TTL answers can request publication before a batch completes.
// This is the explicit-refresh path: a new name takes priority admission.
func (d *Daemon) commitDomain(g *domainGeneration, cache *domaincache.Cache, name string, msg *dns.Msg, errText string, receivedAt time.Time) {
	d.commitDomainForRoute(g, d.domainDNSRouteGen.Load(), cache, name, msg, errText, receivedAt)
}

// commitDomainForRoute is like commitDomain, but also drops a failed or empty
// answer from a previous DNS failover outbound generation without imposing
// backoff when writing to the live cache.
func (d *Daemon) commitDomainForRoute(g *domainGeneration, routeGen uint64, cache *domaincache.Cache, name string, msg *dns.Msg, errText string, receivedAt time.Time) {
	if msg == nil && errText == "" {
		return
	}
	if g == nil {
		if msg != nil {
			cache.ObserveAt(name, msg, "resolved", receivedAt)
			return
		}
		cache.SetErrorAt(name, errText, receivedAt)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.domainGeneration.Load() != g {
		return
	}
	if routeGen != d.domainDNSRouteGen.Load() && (errText != "" || !domaincache.AnswerHasAddresses(name, msg)) {
		d.wakeDomains()
		return
	}
	if msg != nil {
		pub := cache.ObserveAtState(name, msg, "resolved", receivedAt)
		now := time.Now()
		if pub.Revision > d.domainPublished.Load() && publicationUrgent(msg, receivedAt, pub, now) {
			d.requestDomainPublication(pub.Deadline)
		}
		return
	}
	cache.SetErrorAt(name, errText, receivedAt)
}

// commitScheduledDomain stores one admitted background attempt. The
// reservation replaces an evicted victim only after re-checking that it is
// still eligible; an observation that took the place first wins and the stale
// result is dropped rather than evicting again.
func (d *Daemon) commitScheduledDomain(g *domainGeneration, res domaincache.Reservation, msg *dns.Msg, errText string, receivedAt time.Time) {
	d.commitScheduledDomainForRoute(g, d.domainDNSRouteGen.Load(), res, msg, errText, receivedAt)
}

// commitScheduledDomainForRoute is like commitScheduledDomain, but also drops a
// failed or empty answer from a previous DNS failover outbound generation
// without imposing backoff so the scheduler immediately retries on the new outbound.
func (d *Daemon) commitScheduledDomainForRoute(g *domainGeneration, routeGen uint64, res domaincache.Reservation, msg *dns.Msg, errText string, receivedAt time.Time) {
	if msg == nil && errText == "" {
		d.domains.Release(res)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.domainGeneration.Load() != g {
		d.domains.Release(res)
		return
	}
	if routeGen != d.domainDNSRouteGen.Load() && (errText != "" || !domaincache.AnswerHasAddresses(res.Name, msg)) {
		d.domains.Release(res)
		d.wakeDomains()
		return
	}
	pub, stored := d.domains.CommitAttempt(res, msg, errText, receivedAt)
	if stored && msg != nil && pub.Revision > d.domainPublished.Load() && publicationUrgent(msg, receivedAt, pub, time.Now()) {
		d.requestDomainPublication(pub.Deadline)
	}
}

// domainState pairs the applied DNS policy, refresh lifetime and running core
// under the Apply lock. An unready core must not carry a connection-route query.
func (d *Daemon) domainState() (*model.Config, *domainGeneration, engine.Generation) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cfg := d.live.Load()
	var core engine.Generation
	if cfg != nil && cfg.DNS.Route == "connection" && cfg == d.cfg &&
		!d.apply.isStartupBlockedLocked() && d.apply.rollbackPendingLocked() == nil && !d.dependenciesPending {
		core = d.eng.Generation()
	}
	return cfg, d.domainGeneration.Load(), core
}

// RefreshDomains resolves up to maxDomainsPerRefresh names with bounded
// concurrency. Preview uses an isolated cache; applied refreshes require names
// in the live configuration.
func (d *Daemon) RefreshDomains(ctx context.Context, names []string, preview bool) (DomainStatus, error) {
	if len(names) == 0 || len(names) > maxDomainsPerRefresh {
		return DomainStatus{}, fmt.Errorf("between 1 and %d domains required", maxDomainsPerRefresh)
	}
	cfg, g, core := d.domainState()
	if cfg == nil {
		return DomainStatus{}, fmt.Errorf("daemon is not running")
	}
	ctx, cancel := domainQueryContext(ctx, g, core)
	defer cancel()
	clean, err := prepareDomainRefreshNamesWithLocal(cfg, d.activeLocalDNS(), names, preview)
	if err != nil {
		return DomainStatus{}, err
	}
	cache := d.domains
	commitGen := g
	if preview {
		cache = domaincache.New(time.Now)
		commitGen = nil
	}
	dnsCfg := d.dnsConfig(cfg.DNS, cfg)
	dnsCfg.Timeout = 3 * time.Second
	resolver := dnsfront.New(dnsCfg)
	defer resolver.CloseIdle()
	var wg sync.WaitGroup
	for _, name := range clean {
		if d.live.Load() != cfg {
			wg.Wait()
			return DomainStatus{}, fmt.Errorf("configuration changed")
		}
		select {
		case d.domainSlots <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return DomainStatus{}, ctx.Err()
		}
		if d.domainGeneration.Load() != g {
			<-d.domainSlots
			d.wakeDomains()
			wg.Wait()
			if ctx.Err() != nil {
				return DomainStatus{}, ctx.Err()
			}
			return DomainStatus{}, fmt.Errorf("configuration changed")
		}
		if _, isLocal := d.lookupLocalDNS(name); isLocal {
			<-d.domainSlots
			d.wakeDomains()
			continue
		}
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			defer func() {
				<-d.domainSlots
				d.wakeDomains()
			}()
			if d.domainGeneration.Load() != g {
				return
			}
			if _, isLocal := d.lookupLocalDNS(name); isLocal {
				return
			}
			routeGen := d.domainDNSRouteGen.Load()
			msg, errText, receivedAt := queryDomain(ctx, resolver, name)
			d.commitDomainForRoute(commitGen, routeGen, cache, name, msg, errText, receivedAt)
		}(name)
	}
	wg.Wait()
	if ctx.Err() != nil {
		return DomainStatus{}, ctx.Err()
	}
	if preview {
		return DomainStatus{Records: cache.Snapshot(nil), Conflicts: map[string][]string{}, Application: "preview"}, nil
	}
	d.flushDomains()
	d.wakeDomains()
	return d.Domains(), nil
}

// prepareDomainRefreshNames rejects a whole batch before it can admit any work
// and keeps the first occurrence of each canonical name. Names answered by an
// applied local record are skipped, so they are never sent upstream.
func prepareDomainRefreshNames(cfg *model.Config, names []string, preview bool) ([]string, error) {
	return prepareDomainRefreshNamesWithLocal(cfg, cfg.DNS.LocalDNS(), names, preview)
}

func prepareDomainRefreshNamesWithLocal(cfg *model.Config, local model.LocalDNS, names []string, preview bool) ([]string, error) {
	matcher := compile.NewDomainMatcher(cfg)
	clean := make([]string, 0, len(names))
	seen := map[string]bool{}
	for _, name := range names {
		e, err := model.ParseEntry(name)
		if err != nil || e.Kind != model.EntryDomain {
			return nil, fmt.Errorf("invalid domain: %s", name)
		}
		if _, ok := local.Lookup(e.Domain); ok {
			continue
		}
		if !preview && !matcher.Match(e.Domain) {
			return nil, fmt.Errorf("domain is not in the applied list: %s", e.Domain)
		}
		if !seen[e.Domain] {
			clean = append(clean, e.Domain)
			seen[e.Domain] = true
		}
	}
	return clean, nil
}
