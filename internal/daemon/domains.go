package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

// DomainStatus reports cached DNS routes and file-write status, without certifying
// that the engine has reloaded those files.
type DomainStatus struct {
	Records     []domaincache.Record `json:"records"`
	Conflicts   map[string][]string  `json:"conflicts"`
	Limited     bool                 `json:"limited"`
	Error       string               `json:"error,omitempty"`
	WrittenAt   time.Time            `json:"written_at"`
	Application string               `json:"application"`
	Demo        bool                 `json:"demo,omitempty"`
}

// observeDomain retains device DNS answers only for currently configured
// domains. The frontend supplies the wire receipt time, so a reply delayed
// behind the cache lock cannot look newer than a service answer that already
// committed. Short-TTL answers can advance a pending rule-file publication.
func (d *Daemon) observeDomain(name string, m *dns.Msg, receivedAt time.Time) {
	cfg := d.live.Load()
	name = domaincache.Normalize(name)
	if cfg != nil && compile.MatchesDomain(cfg, name) {
		revision := d.domains.ObserveAt(name, m, "observed", receivedAt)
		if shortTTL(m) {
			if revision > d.domainPublished.Load() {
				d.requestDomainPublication()
			}
			d.wakeDomains()
		}
	}
}

// shortTTL reports answers whose renewal lead is shorter than one scheduler scan,
// so the next wake must use the answer's own deadline instead of a periodic check.
func shortTTL(m *dns.Msg) bool {
	for _, rr := range m.Answer {
		switch rr := rr.(type) {
		case *dns.A:
			if rr.Hdr.Ttl <= 2 {
				return true
			}
		case *dns.CNAME:
			if rr.Hdr.Ttl <= 2 {
				return true
			}
		}
	}
	return false
}

// wakeDomains asks the scheduler to re-evaluate without waiting for its next scan.
func (d *Daemon) wakeDomains() {
	select {
	case d.domainWake <- struct{}{}:
	default:
	}
}

// requestDomainPublication asks the scheduler to rewrite changed rule sets
// before the periodic flush. The one-slot channel and the scheduler's short
// floor coalesce bursts of short-TTL answers into one publication.
func (d *Daemon) requestDomainPublication() {
	select {
	case d.domainUrgent <- struct{}{}:
	default:
	}
}

// domainRecords filters fresh cache records against the current configuration.
func (d *Daemon) domainRecords() []domaincache.Record {
	records, _ := d.domainSnapshot()
	return records
}

func (d *Daemon) domainSnapshot() ([]domaincache.Record, uint64) {
	cfg := d.live.Load()
	if cfg == nil {
		return []domaincache.Record{}, 0
	}
	records, revision := d.domains.SnapshotWithRevision(nil)
	out := records[:0]
	matcher := compile.NewDomainMatcher(cfg)
	for _, r := range records {
		if matcher.Match(r.Name) {
			out = append(out, r)
		}
	}
	return out, revision
}

// Domains returns cache records, shared-IP conflicts, and the latest write status.
func (d *Daemon) Domains() DomainStatus {
	records := d.domainRecords()
	st := DomainStatus{Records: records, Conflicts: map[string][]string{}, Limited: d.domains.Limited(), Application: "files_written_reload_pending"}
	st.Conflicts = domainConflicts(d.live.Load(), records)
	for _, r := range records {
		st.Limited = st.Limited || r.Limited
	}
	d.domainMu.Lock()
	st.WrittenAt = d.domainWritten
	st.Error = d.domainError
	d.domainMu.Unlock()
	return st
}
func recordsMap(records []domaincache.Record) map[string][]string {
	out := map[string][]string{}
	for _, r := range records {
		for _, a := range r.Addresses {
			out[r.Name] = append(out[r.Name], a.IP)
		}
	}
	return out
}

// flushDomains serializes with Apply, preventing stale writes after group edits.
func (d *Daemon) flushDomains() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg == nil {
		return
	}
	d.writeDNSLocked()
	if d.domainError == "" {
		d.cleanDNSFilesLocked()
	}
}

// writeDNSLocked writes changed DNS fallback sets while d.mu is held, and records
// write progress under domainMu.
func (d *Daemon) writeDNSLocked() {
	records, revision := d.domainSnapshot()
	sets := compile.DNSRuleSets(d.cfg, recordsMap(records))
	fingerprint, _ := json.Marshal(sets)
	d.domainMu.Lock()
	defer d.domainMu.Unlock()
	if bytes.Equal(fingerprint, d.domainFingerprint) && d.domainError == "" {
		d.domainPublished.Store(revision)
		return
	}
	for name, raw := range sets {
		if err := writeFile(filepath.Join(d.opt.RuleSetDir, name), raw, 0o644); err != nil {
			d.domainError = err.Error()
			return
		}
	}
	d.domainFingerprint = fingerprint
	d.domainWritten = time.Now()
	d.domainError = ""
	d.domainPublished.Store(revision)
}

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
}

const (
	// maxDomainsPerRefresh bounds one API refresh request; the background
	// scheduler dispatches at most one name per free resolver slot.
	maxDomainsPerRefresh = 100
	// domainRetryFloor spaces retries after a failed or empty answer.
	domainRetryFloor = 30 * time.Second
	// domainFlushInterval is the ordinary rule-set publication cadence.
	domainFlushInterval = time.Second
	// domainUrgentFlushInterval spaces urgent rebuilds so short-TTL answers
	// can advance publication without rebuilding on each completion.
	domainUrgentFlushInterval = 100 * time.Millisecond
	// domainProbeInterval spaces background admission of a name missing from a
	// full cache, so capacity pressure cannot run an eviction/refresh loop.
	domainProbeInterval = 30 * time.Second
	// domainObservedWindow keeps a device-observed subdomain warm after its
	// last observation even when the configuration only matches its parent.
	domainObservedWindow = 10 * time.Minute
)

// domainQueryContext cancels one query when its configuration generation is replaced.
func (d *Daemon) domainQueryContext(ctx context.Context, g *domainGeneration) (context.Context, context.CancelFunc) {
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
// is captured before any caller lock, so a reply held behind d.mu keeps the
// lifetime measured from the wire. DNS failures are returned for the caller to
// record; cancellation is not a DNS failure.
func queryDomain(ctx context.Context, resolver *dnsfront.Server, name string) (*dns.Msg, string, time.Time) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeA)
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp := resolver.ResolveRaw(qctx, q)
	receivedAt := time.Now()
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
func (d *Daemon) commitDomain(g *domainGeneration, cache *domaincache.Cache, name string, msg *dns.Msg, errText string, receivedAt time.Time) {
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
	if msg != nil {
		revision := cache.ObserveAt(name, msg, "resolved", receivedAt)
		if shortTTL(msg) && revision > d.domainPublished.Load() {
			d.requestDomainPublication()
		}
		return
	}
	cache.SetErrorAt(name, errText, receivedAt)
}

// domainState reads the applied configuration and its generation under the
// Apply lock, so a resolver is never paired with a different refresh lifetime.
func (d *Daemon) domainState() (*model.Config, *domainGeneration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.live.Load(), d.domainGeneration.Load()
}

// RefreshDomains resolves up to maxDomainsPerRefresh names with bounded
// concurrency. Preview uses an isolated cache; applied refreshes require names
// in the live configuration.
func (d *Daemon) RefreshDomains(ctx context.Context, names []string, preview bool) (DomainStatus, error) {
	if len(names) == 0 || len(names) > maxDomainsPerRefresh {
		return DomainStatus{}, fmt.Errorf("between 1 and %d domains required", maxDomainsPerRefresh)
	}
	cfg, g := d.domainState()
	if cfg == nil {
		return DomainStatus{}, fmt.Errorf("daemon is not running")
	}
	ctx, cancel := d.domainQueryContext(ctx, g)
	defer cancel()
	matcher := compile.NewDomainMatcher(cfg)
	clean := make([]string, 0, len(names))
	seen := map[string]bool{}
	for _, name := range names {
		e, err := model.ParseEntry(name)
		if err != nil || e.Kind != model.EntryDomain {
			return DomainStatus{}, fmt.Errorf("invalid domain: %s", name)
		}
		if !preview && !matcher.Match(e.Domain) {
			return DomainStatus{}, fmt.Errorf("domain is not in the applied list: %s", e.Domain)
		}
		if !seen[e.Domain] {
			clean = append(clean, e.Domain)
			seen[e.Domain] = true
		}
	}
	cache := d.domains
	commitGen := g
	if preview {
		cache = domaincache.New(time.Now)
		commitGen = nil
	}
	dnsCfg := d.dnsConfig(cfg.DNS)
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
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			defer func() {
				<-d.domainSlots
				d.wakeDomains()
			}()
			msg, errText, receivedAt := queryDomain(ctx, resolver, name)
			d.commitDomain(commitGen, cache, name, msg, errText, receivedAt)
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

// runDomains renews due names in free resolver slots and rebuilds the DNS rule
// sets at a fixed cadence. Completions wake the loop so a freed slot is reused
// at once, but a changed short-TTL answer requests an urgent rebuild that is
// coalesced to at most one per domainUrgentFlushInterval; everything else
// waits for the periodic cadence, and no scan runs while every slot is busy.
func (d *Daemon) runDomains(ctx context.Context) {
	var wg sync.WaitGroup
	var resolver *dnsfront.Server
	var generation *domainGeneration
	defer func() {
		wg.Wait()
		if resolver != nil {
			resolver.CloseIdle()
		}
	}()
	inflight := map[string]bool{}
	retriesInFlight := 0
	done := make(chan string, cap(d.domainSlots))
	var nextFlush, lastFlush, urgentAt time.Time
	var lastProbe, nextReclaim time.Time
	wait := time.Duration(0)
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.domainUrgent:
			if at := urgentPublicationAt(lastFlush); urgentAt.IsZero() || at.Before(urgentAt) {
				urgentAt = at
			}
		case <-d.domainWake:
		case name := <-done:
			if inflight[name] {
				retriesInFlight--
			}
			delete(inflight, name)
		case <-time.After(wait):
		}
		// Absorb completions that arrived while the previous scan was running.
		for drained := false; !drained; {
			select {
			case name := <-done:
				if inflight[name] {
					retriesInFlight--
				}
				delete(inflight, name)
			default:
				drained = true
			}
		}

		now := time.Now()
		if (!urgentAt.IsZero() && !now.Before(urgentAt)) || !now.Before(nextFlush) {
			d.flushDomains()
			lastFlush = time.Now()
			urgentAt = time.Time{}
			nextFlush = lastFlush.Add(domainFlushInterval)
		}
		wait = time.Until(nextFlush)
		if !urgentAt.IsZero() {
			wait = min(wait, time.Until(urgentAt))
		}
		if wait < 0 {
			wait = 0
		}
		cfg, gen := d.domainState()
		if cfg == nil {
			continue
		}
		if resolver == nil || gen != generation {
			if resolver != nil {
				resolver.CloseIdle()
			}
			dnsCfg := d.dnsConfig(cfg.DNS)
			dnsCfg.Timeout = 3 * time.Second
			resolver = dnsfront.New(dnsCfg)
			generation = gen
			nextReclaim = time.Time{}
		}
		free := cap(d.domainSlots) - len(d.domainSlots)
		if free == 0 {
			// The completion channel wakes this loop when a slot frees, so a
			// full wave never scans the cache and configuration in vain.
			continue
		}
		records := d.domainRecords()
		now = time.Now()
		names := refreshDomainNames(cfg, records, now)
		existing := make(map[string]domaincache.Record, len(records))
		for _, r := range records {
			existing[r.Name] = r
		}
		// A full cache can be dominated by records from an earlier
		// configuration or by matching children the scheduler no longer
		// renews. Reclaim those under the current generation before admission
		// throttling, so a replacement list does not queue behind stale slots.
		saturated := len(names) > domaincache.MaxRecords && d.domains.Size() >= domaincache.MaxRecords
		if saturated && !now.Before(nextReclaim) {
			active := 0
			for _, name := range names {
				if _, ok := existing[name]; ok {
					active++
				}
			}
			if active < d.domains.Size() {
				if !d.retainScheduled(gen, cfg) {
					continue
				}
				nextReclaim = time.Now().Add(domainFlushInterval)
				records = d.domainRecords()
				existing = make(map[string]domaincache.Record, len(records))
				for _, r := range records {
					existing[r.Name] = r
				}
				saturated = len(names) > domaincache.MaxRecords && d.domains.Size() >= domaincache.MaxRecords
			}
		}
		queue := domainRefreshQueue(names, existing, inflight, now)
		var picked []string
		probed := false
		// Only names the scheduler can renew compete for the cache limit.
		if saturated {
			picked, probed = pickSaturatedRefreshes(queue, existing, free, retriesInFlight > 0, now.Sub(lastProbe) >= domainProbeInterval)
		} else {
			picked = pickDomainRefreshes(queue, existing, free, retriesInFlight > 0)
		}
		for _, name := range picked {
			select {
			case d.domainSlots <- struct{}{}:
			default:
				continue
			}
			if probed && name == picked[len(picked)-1] {
				lastProbe = now
			}
			qctx, cancel := d.domainQueryContext(ctx, gen)
			inflight[name] = domainRefreshRetry(existing[name])
			if inflight[name] {
				retriesInFlight++
			}
			wg.Add(1)
			go func(name string, resolver *dnsfront.Server, gen *domainGeneration, qctx context.Context, cancel context.CancelFunc) {
				defer wg.Done()
				defer cancel()
				defer func() {
					<-d.domainSlots
					select {
					case done <- name:
					case <-ctx.Done():
					}
				}()
				msg, errText, receivedAt := queryDomain(qctx, resolver, name)
				d.commitDomain(gen, d.domains, name, msg, errText, receivedAt)
			}(name, resolver, gen, qctx, cancel)
		}
		for _, name := range names {
			if _, busy := inflight[name]; busy {
				continue
			}
			if at := domainRefreshAt(existing[name]); at.After(now) {
				wait = min(wait, at.Sub(now))
			}
		}
		// The scan above can outlast a deadline, so refresh the wait before
		// blocking; otherwise an urgent publication could slip past its floor.
		wait = min(wait, time.Until(nextFlush))
		if !urgentAt.IsZero() {
			wait = min(wait, time.Until(urgentAt))
		}
		if wait < 0 {
			wait = 0
		}
	}
}

// urgentPublicationAt is the earliest rebuild allowed after a changed short-TTL
// answer. It keeps bursts coalesced without sliding the deadline forward.
func urgentPublicationAt(lastFlush time.Time) time.Time {
	if lastFlush.IsZero() {
		return time.Now()
	}
	return lastFlush.Add(domainUrgentFlushInterval)
}

// retainScheduled reclaims inactive cache slots without dropping live client
// routes. It re-checks the generation and tests client eligibility from the
// current records under the cache lock, not from the scheduler snapshot.
func (d *Daemon) retainScheduled(gen *domainGeneration, cfg *model.Config) bool {
	configured := compile.DomainNames(cfg)
	keep := make(map[string]bool, len(configured))
	for _, name := range configured {
		keep[domaincache.Normalize(name)] = true
	}
	matcher := compile.NewDomainMatcher(cfg)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.domainGeneration.Load() != gen {
		return false
	}
	now := time.Now()
	d.domains.Retain(func(name string, observedAt time.Time, liveClient bool) bool {
		if keep[name] {
			return true
		}
		return (liveClient || domainRecentlyObserved(observedAt, now)) && matcher.Match(name)
	})
	return true
}

// pickSaturatedRefreshes fills free slots with retained renewals first, then
// admits at most one missing name when the probe interval has elapsed. A full
// cache therefore keeps renewing what it admitted and cannot cycle evicted
// names on every completion; a configuration change still warms one new name
// per probe interval. Missing names otherwise enter through device
// observations or an explicit RefreshDomains call.
func pickSaturatedRefreshes(due []string, existing map[string]domaincache.Record, free int, retryRunning, probeDue bool) ([]string, bool) {
	retained := make([]string, 0, len(due))
	for _, name := range due {
		if _, ok := existing[name]; ok {
			retained = append(retained, name)
		}
	}
	picked := pickDomainRefreshes(retained, existing, free, retryRunning)
	if !probeDue || len(picked) >= free {
		return picked, false
	}
	for _, name := range due {
		if _, ok := existing[name]; !ok {
			return append(picked, name), true
		}
	}
	return picked, false
}

// domainRefreshQueue orders due renewals by expiry, ahead of ordinary retries.
func domainRefreshQueue(names []string, existing map[string]domaincache.Record, inflight map[string]bool, now time.Time) []string {
	type dueName struct {
		name  string
		at    time.Time
		retry bool
	}
	due := make([]dueName, 0, len(names))
	for _, name := range names {
		if _, busy := inflight[name]; busy {
			continue
		}
		r := existing[name]
		if !domainRefreshDue(r, now) {
			continue
		}
		retry := domainRefreshRetry(r)
		at := r.AnswerExpiresAt
		if retry {
			at = domainRefreshAt(r)
		}
		if at.IsZero() {
			at = now // no attempt history: due, but without historical priority
		}
		due = append(due, dueName{name: name, at: at, retry: retry})
	}
	sort.Slice(due, func(i, j int) bool {
		if due[i].retry != due[j].retry {
			return !due[i].retry
		}
		if !due[i].at.Equal(due[j].at) {
			return due[i].at.Before(due[j].at)
		}
		return due[i].name < due[j].name
	})
	out := make([]string, len(due))
	for i, d := range due {
		out[i] = d.name
	}
	return out
}

// domainRefreshAt is when a name should be resolved again. A failed or empty
// answer waits at least 30 seconds even while cached addresses remain routable.
// A known positive answer uses the latest answer's renewal deadline; a missing
// or zero deadline means the name is due now.
func domainRefreshAt(r domaincache.Record) time.Time {
	if r.Error != "" || !r.HadAddresses {
		if r.AttemptedAt.IsZero() {
			return time.Time{}
		}
		return r.AttemptedAt.Add(domainRetryFloor)
	}
	return r.RenewAt
}

// domainRefreshDue reports whether a name has reached its renewal deadline.
func domainRefreshDue(r domaincache.Record, now time.Time) bool {
	return !now.Before(domainRefreshAt(r))
}

// pickDomainRefreshes limits a dispatch wave to free slots and keeps one slot for
// a due retry when live records fill it, so short TTLs cannot starve error retries.
func pickDomainRefreshes(due []string, existing map[string]domaincache.Record, free int, retryRunning bool) []string {
	if free <= 0 || len(due) == 0 {
		return nil
	}
	if free > len(due) {
		free = len(due)
	}
	if retryRunning {
		return due[:free]
	}
	picked := append([]string(nil), due[:free]...)
	for _, name := range picked {
		if domainRefreshRetry(existing[name]) {
			return picked
		}
	}
	for _, name := range due[free:] {
		if domainRefreshRetry(existing[name]) {
			picked[free-1] = name
			break
		}
	}
	return picked
}

// domainRefreshRetry reports a record whose last attempt did not produce addresses.
func domainRefreshRetry(r domaincache.Record) bool {
	return r.Error != "" || !r.HadAddresses
}

func containsName(names []string, name string) bool {
	for _, n := range names {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

// domainRecentlyObserved reports a device observation young enough for the
// scheduler to keep renewing its name without a configured match.
func domainRecentlyObserved(observedAt, now time.Time) bool {
	return !observedAt.IsZero() && now.Sub(observedAt) < domainObservedWindow
}

// refreshDomainNames keeps configured roots and recently observed subdomains warm;
// service refreshes do not count as device use.
func refreshDomainNames(cfg *model.Config, records []domaincache.Record, now time.Time) []string {
	names := compile.DomainNames(cfg)
	matcher := compile.NewDomainMatcher(cfg)
	seen := map[string]bool{}
	for _, n := range names {
		seen[n] = true
	}
	for _, r := range records {
		if matcher.Match(r.Name) && !seen[r.Name] && domainRecentlyObserved(r.ObservedAt, now) {
			names = append(names, r.Name)
			seen[r.Name] = true
		}
	}
	return names
}

// domainConflicts identifies cached IPs shared by distinct group rule-sets.
func domainConflicts(cfg *model.Config, records []domaincache.Record) map[string][]string {
	out := map[string][]string{}
	if cfg == nil {
		return out
	}
	groups := map[string]map[string]bool{}
	for _, g := range cfg.Groups {
		if g.Disabled {
			continue
		}
		if g.IsGeo() {
			continue
		}
		m := compile.NewDomainMatcher(&model.Config{Groups: []model.Group{g}})
		for _, r := range records {
			if !m.Match(r.Name) {
				continue
			}
			for _, a := range r.Addresses {
				if groups[a.IP] == nil {
					groups[a.IP] = map[string]bool{}
				}
				groups[a.IP][compile.DomainTag(g)] = true
				out[a.IP] = appendUnique(out[a.IP], g.Name+" · "+r.Name)
			}
		}
	}
	for ip := range out {
		if len(groups[ip]) < 2 {
			delete(out, ip)
		}
	}
	return out
}
func appendUnique(ss []string, s string) []string {
	for _, x := range ss {
		if x == s {
			return ss
		}
	}
	return append(ss, s)
}

// dnsRouteNote explains potential DNS-derived routing for connection journal entries.
func dnsRouteNote(cfg *model.Config, records []domaincache.Record, raw, ip string) string {
	if cfg == nil || !strings.Contains(raw, "dns-") {
		return ""
	}
	names := []string{}
	for _, g := range cfg.Groups {
		if g.Disabled {
			continue
		}
		if !strings.Contains(raw, compile.DomainTag(g)) {
			continue
		}
		m := compile.NewDomainMatcher(&model.Config{Groups: []model.Group{g}})
		for _, r := range records {
			if !m.Match(r.Name) {
				continue
			}
			for _, a := range r.Addresses {
				if a.IP == ip {
					names = appendUnique(names, r.Name)
				}
			}
		}
	}
	sort.Strings(names)
	if len(names) > 4 {
		names = append(names[:4], "…")
	}
	note := " · DNS: " + strings.Join(names, ", ")
	if len(domainConflicts(cfg, records)[ip]) > 1 {
		note += " · ambiguous IP, using group order"
	}
	return note
}

// Called after Apply/rollback is finished, never while the old engine still uses its files.
func (d *Daemon) cleanDNSFilesLocked() {
	keep := compile.DNSRuleSets(d.cfg, nil)
	entries, err := os.ReadDir(d.opt.RuleSetDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() && strings.HasPrefix(name, "dns-") && strings.HasSuffix(name, ".json") {
			if _, ok := keep[name]; !ok {
				if err := os.Remove(filepath.Join(d.opt.RuleSetDir, name)); err != nil && !os.IsNotExist(err) {
					d.log.Warn("failed to remove stale DNS rule set", "err", err)
				}
			}
		}
	}
}
