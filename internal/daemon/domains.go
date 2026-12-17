package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/engine"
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

// observeDomain records a matched device answer at its upstream receipt time
// and preserves the existing publication deadline for short-lived addresses.
func (d *Daemon) observeDomain(name string, m *dns.Msg, receivedAt time.Time) domaincache.Publication {
	pub := d.domains.ObserveAtState(name, m, "observed", receivedAt)
	now := time.Now()
	if pub.Revision > d.domainPublished.Load() && publicationUrgent(m, receivedAt, pub, now) {
		d.requestDomainPublication(pub.Deadline)
	}
	if shortTTL(m, receivedAt, now) {
		d.wakeDomains()
	}
	return pub
}

// observeDomainReply is called under DNS admission, so it only touches the
// cache, immutable policy, and lock-free engine generation. Disk publication
// and the listener's bounded wait happen outside admission.
func (d *Daemon) observeDomainReply(name string, m *dns.Msg, receivedAt time.Time) dnsfront.AnswerRoute {
	matcher := d.domainFallback.Load()
	if matcher == nil {
		return dnsfront.AnswerRoute{}
	}
	var tags []string
	for tag := range matcher.Tags(name) {
		if !slices.Contains(tags, tag) {
			tags = append(tags, tag)
		}
	}
	if len(tags) == 0 {
		return dnsfront.AnswerRoute{}
	}
	generation := d.eng.Generation()
	pub := d.observeDomain(name, m, receivedAt)
	addresses, cacheable, overLimit := domaincache.RouteAddresses(name, m, receivedAt, time.Now())
	if overLimit {
		return dnsfront.AnswerRoute{Check: func() bool { return false }}
	}
	if len(addresses) == 0 {
		return dnsfront.AnswerRoute{}
	}
	route := dnsfront.AnswerRoute{Check: func() bool {
		return d.domainReplyRoutesReady(generation, tags, addresses)
	}}
	if cacheable {
		route.Publish = func() {
			if pub.Revision > d.domainPublished.Load() && d.domainFirstQueued.CompareAndSwap(false, true) {
				d.requestDomainPublication(time.Time{})
			}
		}
	}
	return route
}

// domainReplyRoutesReady requires every terminal address in every matched set
// without switching away from the core captured at observation.
func (d *Daemon) domainReplyRoutesReady(generation engine.Generation, tags []string, addresses []netip.Addr) bool {
	for _, tag := range tags {
		set := d.eng.RuleSetAt(generation, tag)
		if set == nil {
			return false
		}
		// A generated fallback set is exactly one ip_cidr rule.
		ipSets := set.ExtractIPSet()
		if len(ipSets) != 1 {
			return false
		}
		for _, ip := range addresses {
			if !ipSets[0].Contains(ip) {
				return false
			}
		}
	}
	return d.eng.Generation() == generation
}

// publicationUrgent reports whether a visible change needs a write before the
// next ordinary scan: either an address it just made visible expires within the
// short-lifetime window, or the answer itself has little life left.
func publicationUrgent(m *dns.Msg, receivedAt time.Time, pub domaincache.Publication, now time.Time) bool {
	if !pub.Deadline.IsZero() && !pub.Deadline.After(now.Add(domainShortLifetime)) {
		return true
	}
	return shortTTL(m, receivedAt, now)
}

// shortTTL reports an answer whose original TTL is already short, or whose
// remaining lifetime from the wire receipt is shorter than one scheduler scan.
// The second check uses the receipt, so a long original TTL delayed behind
// route journaling or the observer still counts as short and wakes the
// publisher before the address expires. The original clause also covers clock
// skew between a test's cache clock and the wall clock.
func shortTTL(m *dns.Msg, receivedAt, now time.Time) bool {
	if m == nil {
		return false
	}
	for _, rr := range m.Answer {
		var ttl uint32
		switch rr := rr.(type) {
		case *dns.A:
			ttl = rr.Hdr.Ttl
		case *dns.CNAME:
			ttl = rr.Hdr.Ttl
		default:
			continue
		}
		if ttl == 0 {
			continue
		}
		if ttl <= 2 {
			return true
		}
		if !receivedAt.Add(time.Duration(ttl) * time.Second).After(now.Add(domainShortLifetime)) {
			return true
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

// requestDomainPublication asks the scheduler to rewrite changed rule sets and
// carries the earliest expiry that makes the write urgent. The one-slot channel
// wakes the loop; the deadline is merged under domainUrgentMu so a burst cannot
// drop an earlier window. The scheduler bypasses its coalescing floor only when
// that deadline falls inside the pause.
func (d *Daemon) requestDomainPublication(deadline time.Time) {
	if !deadline.IsZero() {
		d.domainUrgentMu.Lock()
		if d.domainUrgentAt.IsZero() || deadline.Before(d.domainUrgentAt) {
			d.domainUrgentAt = deadline
		}
		d.domainUrgentMu.Unlock()
	}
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
	view := d.domainView()
	return view.records, view.revision
}

// domainView is one pruned cache projection filtered to the live configuration,
// with the publication counters and deadlines observed under the same locks.
type domainView struct {
	records           []domaincache.Record
	revision          uint64
	promotions        uint64
	promotionDeadline time.Time
	openingAt         time.Time
	openingUntil      time.Time
}

func (d *Daemon) domainView() domainView {
	cfg := d.live.Load()
	if cfg == nil {
		return domainView{}
	}
	return d.domainViewWith(compile.NewDomainMatcher(cfg))
}

// domainViewWith projects the cache through an already-built matcher, so a
// scheduler pass that first read deadlines does not index the configuration
// twice.
func (d *Daemon) domainViewWith(matcher *compile.DomainMatcher) domainView {
	projection := d.domains.Projection(nil)
	records := projection.Records
	out := records[:0]
	view := domainView{revision: projection.Revision, promotions: projection.Promotions, promotionDeadline: projection.PromotionDeadline}
	for _, r := range records {
		if !matcher.Match(r.Name) {
			continue
		}
		out = append(out, r)
		if r.OpeningAt.IsZero() {
			continue
		}
		if view.openingAt.IsZero() || r.OpeningAt.Before(view.openingAt) {
			view.openingAt = r.OpeningAt
		}
		if view.openingUntil.IsZero() || r.OpeningUntil.Before(view.openingUntil) {
			view.openingUntil = r.OpeningUntil
		}
	}
	view.records = out
	return view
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
// It reports whether the rule files reflect the projection; a false result
// leaves revision and promotion watermarks unconfirmed for a retry.
func (d *Daemon) flushDomains() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg == nil {
		return false
	}
	ok := d.writeDNSLocked()
	if ok && d.domainError == "" {
		d.cleanDNSFilesLocked()
	}
	return ok
}

// writeDNSLocked writes changed DNS fallback sets while d.mu is held, and records
// write progress under domainMu. Promotion deadlines are acknowledged only
// after the files reflect them; a failed write leaves them pending.
func (d *Daemon) writeDNSLocked() bool {
	view := d.domainView()
	sets := compile.DNSRuleSets(d.cfg, recordsMap(view.records))
	fingerprint, _ := json.Marshal(sets)
	d.domainMu.Lock()
	if bytes.Equal(fingerprint, d.domainFingerprint) && d.domainError == "" {
		d.domainPublished.Store(view.revision)
		d.domainMu.Unlock()
		d.domains.AcknowledgePromotions(view.promotions)
		return true
	}
	for name, raw := range sets {
		if err := writeFile(d.opt.RuleSetDir, name, raw, 0o644); err != nil {
			d.domainError = err.Error()
			d.domainMu.Unlock()
			return false
		}
	}
	d.domainFingerprint = fingerprint
	d.domainWritten = time.Now()
	d.domainError = ""
	d.domainPublished.Store(view.revision)
	d.domainMu.Unlock()
	d.domains.AcknowledgePromotions(view.promotions)
	return true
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
	// Leave room for sing-box's 100 ms file-watch debounce between coalesced
	// writes, so a series of fresh replies does not keep resetting it.
	domainUrgentFlushInterval = 125 * time.Millisecond
	// domainShortLifetime is the remaining lifetime below which an answer must
	// wake the publisher before the ordinary scan.
	domainShortLifetime = 2 * time.Second
	// domainProbeInterval spaces background admission of an unknown name once
	// the cache has no free slot. It is measured from the last capacity-taking
	// admission, so a just-filled free slot or replacement cannot immediately
	// start an eviction/refresh loop.
	domainProbeInterval = 30 * time.Second
	// domainObservedWindow keeps a device-observed subdomain warm after its
	// last observation even when the configuration only matches its parent.
	domainObservedWindow = 10 * time.Minute
)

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
		d.startupBlocked == nil && d.rollbackPending == nil && !d.dependenciesPending {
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
	clean, err := prepareDomainRefreshNames(cfg, names, preview)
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

// prepareDomainRefreshNames rejects a whole batch before it can admit any work
// and keeps the first occurrence of each canonical name.
func prepareDomainRefreshNames(cfg *model.Config, names []string, preview bool) ([]string, error) {
	matcher := compile.NewDomainMatcher(cfg)
	clean := make([]string, 0, len(names))
	seen := map[string]bool{}
	for _, name := range names {
		e, err := model.ParseEntry(name)
		if err != nil || e.Kind != model.EntryDomain {
			return nil, fmt.Errorf("invalid domain: %s", name)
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

// runDomains renews due names in free resolver slots and rebuilds the DNS rule
// sets on a fixed cadence. Completions wake the loop so a freed slot is reused
// at once, but a changed short-TTL answer requests an urgent rebuild that is
// coalesced to at most one per domainUrgentFlushInterval. The loop also wakes
// when a visible address is about to expire while a reserve address is still
// live, so the promoted route can be written before either lifetime ends; that
// publication check precedes the free-slot branch because a file write does not
// occupy a resolver slot. Background admits reserve cache capacity before a
// query leaves, so concurrency cannot promise one slot to several names.
func (d *Daemon) runDomains(ctx context.Context) {
	s := domainScheduler{
		d:        d,
		done:     make(chan string, cap(d.domainSlots)),
		inflight: map[string]bool{},
	}
	defer s.stop()

	wait := time.Duration(0)
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.domainUrgent:
			d.domainUrgentMu.Lock()
			deadline := d.domainUrgentAt
			d.domainUrgentAt = time.Time{}
			d.domainUrgentMu.Unlock()
			s.publication.request(deadline, time.Now())
		case <-d.domainWake:
		case name := <-s.done:
			s.complete(name)
		case <-time.After(wait):
		}
		// Absorb completions that arrived while the previous scan was running.
		s.drainCompletions()
		wait = s.scan(ctx)
	}
}

// domainScheduler owns scheduling state in runDomains. Lookup workers commit
// their reserved attempts and report completion; only the loop retires names.
type domainScheduler struct {
	d           *Daemon
	resolver    *dnsfront.Server
	generation  *domainGeneration
	core        engine.Generation
	publication domainFlushSchedule

	workers         sync.WaitGroup
	done            chan string
	inflight        map[string]bool // value reports whether the attempt is a retry
	retriesInFlight int
	lastAdmit       time.Time
	nextReclaim     time.Time
}

func (s *domainScheduler) stop() {
	s.workers.Wait()
	if s.resolver != nil {
		s.resolver.CloseIdle()
	}
}

func (s *domainScheduler) complete(name string) {
	if s.inflight[name] {
		s.retriesInFlight--
	}
	delete(s.inflight, name)
}

func (s *domainScheduler) drainCompletions() {
	for {
		select {
		case name := <-s.done:
			s.complete(name)
		default:
			return
		}
	}
}

// updateResolver retires the previous pool on either policy or core replacement.
// A core can restart while the applied configuration stays unchanged.
func (s *domainScheduler) updateResolver(cfg *model.Config, gen *domainGeneration, core engine.Generation) {
	if s.resolver != nil && gen == s.generation && core == s.core {
		return
	}
	if s.resolver != nil {
		s.resolver.CloseIdle()
	}
	dnsCfg := s.d.dnsConfig(cfg.DNS, cfg)
	dnsCfg.Timeout = 3 * time.Second
	s.resolver = dnsfront.New(dnsCfg)
	s.generation, s.core = gen, core
	s.nextReclaim = time.Time{}
	s.publication.openingAt, s.publication.openingUntil = time.Time{}, time.Time{}
}

func (s *domainScheduler) freeSlots() int {
	return cap(s.d.domainSlots) - len(s.d.domainSlots)
}

// scan always services publication, even while every lookup slot is occupied.
// Only an admission pass needs the full cache projection.
func (s *domainScheduler) scan(ctx context.Context) time.Duration {
	now := time.Now()
	cfg, gen, core := s.d.domainState()
	freeBefore := s.freeSlots()
	if cfg == nil {
		s.publication.pause(now)
		return s.publication.wait()
	}
	s.updateResolver(cfg, gen, core)
	matcher := compile.NewDomainMatcher(cfg)
	var view domainView
	var deadlines domaincache.Deadlines
	if freeBefore > 0 {
		view = s.d.domainViewWith(matcher)
		deadlines = domaincache.Deadlines{
			PromotionDeadline: view.promotionDeadline,
			OpeningAt:         view.openingAt,
			OpeningUntil:      view.openingUntil,
		}
	} else {
		deadlines = s.d.domains.DeadlineMetadata(matcher.Match)
	}
	s.publication.flushIfDue(s.d, deadlines, now)
	wait := s.publication.wait()

	// A slot may have freed during the write. Otherwise a completion will
	// wake the loop without forcing a full admission scan here.
	free := s.freeSlots()
	if free == 0 {
		return wait
	}
	if freeBefore == 0 {
		view = s.d.domainViewWith(matcher)
	}
	return s.scheduleRefreshes(ctx, cfg, matcher, view.records, free, wait)
}

func (s *domainScheduler) scheduleRefreshes(ctx context.Context, cfg *model.Config, matcher *compile.DomainMatcher, records []domaincache.Record, free int, wait time.Duration) time.Duration {
	now := time.Now()
	names := refreshDomainNames(cfg, records, now)
	existing := indexDomainRecords(records)
	if s.shouldReclaim(names, existing, now) {
		if !s.d.retainScheduled(s.generation, cfg) {
			return wait
		}
		s.nextReclaim = time.Now().Add(domainFlushInterval)
		view := s.d.domainViewWith(matcher)
		s.publication.openingAt, s.publication.openingUntil = view.openingAt, view.openingUntil
		existing = indexDomainRecords(view.records)
		now = time.Now()
		if at := s.publication.openingWriteAt(now); !at.IsZero() {
			wait = max(0, min(wait, time.Until(at)))
		}
	}

	s.dispatch(ctx, names, existing, free, now)
	for _, name := range names {
		if _, busy := s.inflight[name]; busy {
			continue
		}
		if at := domainRefreshAt(existing[name]); at.After(now) {
			wait = min(wait, at.Sub(now))
		}
	}
	// The admission scan can outlast the write deadline.
	return min(wait, s.publication.wait())
}

func indexDomainRecords(records []domaincache.Record) map[string]domaincache.Record {
	existing := make(map[string]domaincache.Record, len(records))
	for _, r := range records {
		existing[r.Name] = r
	}
	return existing
}

// shouldReclaim lets a replacement configuration reclaim inactive cache slots
// before paced admission would queue new names behind the old records.
func (s *domainScheduler) shouldReclaim(names []string, existing map[string]domaincache.Record, now time.Time) bool {
	if s.d.domains.HasCapacity() || now.Before(s.nextReclaim) {
		return false
	}
	active := 0
	for _, name := range names {
		if _, ok := existing[name]; ok {
			active++
		}
	}
	return active < s.d.domains.Size()
}

// dispatch starts a wave of reserved lookups. A full cache admits retained
// renewals and at most one paced replacement probe.
func (s *domainScheduler) dispatch(ctx context.Context, names []string, existing map[string]domaincache.Record, free int, now time.Time) {
	d := s.d
	queue := domainRefreshQueue(names, existing, s.inflight, now)
	var picked []string
	var probed bool
	retryRunning := s.retriesInFlight > 0
	if d.domains.HasCapacity() {
		picked = pickDomainRefreshes(queue, existing, free, retryRunning)
	} else {
		picked, probed = pickSaturatedRefreshes(queue, existing, free, retryRunning, now.Sub(s.lastAdmit) >= domainProbeInterval)
	}
	resolver, gen, core := s.resolver, s.generation, s.core
	for i, name := range picked {
		res, ok := s.reserveQuery(name, probed && i == len(picked)-1)
		if !ok {
			continue
		}
		if res.TakesSlot() {
			s.lastAdmit = now
		}
		qctx, cancel := domainQueryContext(ctx, gen, core)
		retry := domainRefreshRetry(existing[name])
		s.inflight[name] = retry
		if retry {
			s.retriesInFlight++
		}
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			defer cancel()
			defer func() {
				<-d.domainSlots
				select {
				case s.done <- name:
				case <-ctx.Done():
				}
			}()
			msg, errText, receivedAt := queryDomain(qctx, resolver, name)
			d.commitScheduledDomain(gen, res, msg, errText, receivedAt)
		}()
	}
}

// reserveQuery claims cache capacity and a resolver slot together. A manual
// refresh can take the slot after the scan counted it but before dispatch.
func (s *domainScheduler) reserveQuery(name string, allowEviction bool) (domaincache.Reservation, bool) {
	res, ok := s.d.domains.Reserve(name, allowEviction)
	if !ok {
		return res, false
	}
	select {
	case s.d.domainSlots <- struct{}{}:
		return res, true
	default:
		s.d.domains.Release(res)
		return domaincache.Reservation{}, false
	}
}

// domainFlushSchedule tracks the earliest eligible write independently of
// resolver admission. Failures pace urgent and slot-opening writes alike.
type domainFlushSchedule struct {
	nextFlush, lastFlush, urgentAt, retryAt time.Time
	openingAt, openingUntil                 time.Time
}

func (p *domainFlushSchedule) pause(now time.Time) {
	*p = domainFlushSchedule{nextFlush: now.Add(domainFlushInterval), lastFlush: p.lastFlush}
}

func (p *domainFlushSchedule) request(deadline, now time.Time) {
	p.armUrgent(urgentWriteAt(p.lastFlush, deadline, now))
}

func (p *domainFlushSchedule) armUrgent(at time.Time) {
	at = capWriteAt(at, p.retryAt)
	if p.urgentAt.IsZero() || at.Before(p.urgentAt) {
		p.urgentAt = at
	}
}

func (p *domainFlushSchedule) openingWriteAt(now time.Time) time.Time {
	if at := openingFlushAt(p.openingAt, p.openingUntil, p.lastFlush, now); !at.IsZero() {
		return capWriteAt(at, p.retryAt)
	}
	return time.Time{}
}

func (p *domainFlushSchedule) writeAt(now time.Time) time.Time {
	at := p.nextFlush // zero makes the first scan due
	if !p.urgentAt.IsZero() && p.urgentAt.Before(at) {
		at = p.urgentAt
	}
	if opening := p.openingWriteAt(now); !opening.IsZero() && opening.Before(at) {
		at = opening
	}
	return at
}

func (p *domainFlushSchedule) wait() time.Duration {
	return max(0, time.Until(p.writeAt(time.Now())))
}

// flushIfDue adds publication deadlines from the cache, then advances the
// cadence only when a write is attempted. Routine lookup completions never
// turn into a full rule-set rebuild.
func (p *domainFlushSchedule) flushIfDue(d *Daemon, deadlines domaincache.Deadlines, now time.Time) {
	if !p.nextFlush.IsZero() {
		if at := promotionUrgentAt(p.nextFlush, p.lastFlush, deadlines.PromotionDeadline, now); !at.IsZero() {
			p.armUrgent(at)
		}
	}
	p.openingAt, p.openingUntil = selectOpening(p.openingAt, p.openingUntil, deadlines.OpeningAt, deadlines.OpeningUntil, p.lastFlush, now)
	if now.Before(p.writeAt(now)) {
		return
	}
	d.domainFirstQueued.Store(false)
	ok := d.flushDomains()
	p.lastFlush = time.Now()
	p.nextFlush = p.lastFlush.Add(domainFlushInterval)
	if ok {
		p.urgentAt, p.retryAt = time.Time{}, time.Time{}
		p.openingAt, p.openingUntil = deadlines.OpeningAt, deadlines.OpeningUntil
		return
	}
	// Fresh metadata can re-arm an opening, but no attempt bypasses the floor.
	p.openingAt, p.openingUntil = time.Time{}, time.Time{}
	p.retryAt = p.lastFlush.Add(domainUrgentFlushInterval)
	p.urgentAt = p.retryAt
}

// urgentFloor is the earliest coalesced write time after the last flush.
func urgentFloor(lastFlush, now time.Time) time.Time {
	if lastFlush.IsZero() {
		return now
	}
	return lastFlush.Add(domainUrgentFlushInterval)
}

// urgentWriteAt returns when an urgent request may write. A publication
// deadline inside the coalescing pause, including one that expired after it
// was enqueued, bypasses the pause for one attempt that covers every live
// request merged into the notification. A failed write is paced separately by
// the scheduler's retry floor.
func urgentWriteAt(lastFlush, deadline, now time.Time) time.Time {
	floor := urgentFloor(lastFlush, now)
	if !deadline.IsZero() && !deadline.After(floor) {
		return now
	}
	return floor
}

// capWriteAt delays an urgent attempt until the last failed-write retry floor.
func capWriteAt(at, retryAt time.Time) time.Time {
	if !retryAt.IsZero() && at.Before(retryAt) {
		return retryAt
	}
	return at
}

// openingFlushAt coalesces an opening to the floor while the reserve it would
// publish is still live at that floor.
func openingFlushAt(openingAt, openingUntil, lastFlush, now time.Time) time.Time {
	if openingAt.IsZero() {
		return time.Time{}
	}
	floor := urgentFloor(lastFlush, now)
	if openingAt.Before(floor) && floor.Before(openingUntil) {
		return floor
	}
	return openingAt
}

// selectOpening keeps the opening whose computed write is earliest. Comparing
// only timestamps would drop a fresher record that shares the opening time but
// has a shorter publication window.
func selectOpening(armedAt, armedUntil, freshAt, freshUntil, lastFlush, now time.Time) (time.Time, time.Time) {
	switch {
	case armedAt.IsZero():
		return freshAt, freshUntil
	case freshAt.IsZero():
		return armedAt, armedUntil
	case openingFlushAt(freshAt, freshUntil, lastFlush, now).Before(openingFlushAt(armedAt, armedUntil, lastFlush, now)):
		return freshAt, freshUntil
	default:
		return armedAt, armedUntil
	}
}

// promotionUrgentAt returns a coalesced write time when the periodic cadence
// would miss the promotion deadline; zero means the cadence is early enough.
func promotionUrgentAt(nextFlush, lastFlush, deadline, now time.Time) time.Time {
	if deadline.IsZero() || nextFlush.Before(deadline) {
		return time.Time{}
	}
	return urgentWriteAt(lastFlush, deadline, now)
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
// observations or an explicit RefreshDomains call. The cache re-checks the
// promised victim at commit and refuses the insert if it became protected.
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
	scoped := cfg.OpenWrtGroup()
	for i, g := range cfg.Groups {
		if g.Disabled || &cfg.Groups[i] == scoped || g.IsGeo() || len(g.UDPPorts) != 0 || g.Target == model.TargetBlock {
			continue
		}
		addDomainConflictClaims(g, records, groups, out)
	}
	for ip := range out {
		if len(groups[ip]) < 2 {
			delete(out, ip)
		}
	}
	return out
}

// addDomainConflictClaims keeps tag identity separate from ordered display labels.
func addDomainConflictClaims(g model.Group, records []domaincache.Record, groups map[string]map[string]bool, labels map[string][]string) {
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
			labels[a.IP] = appendUnique(labels[a.IP], g.Name+" · "+r.Name)
		}
	}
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
	scoped := cfg.OpenWrtGroup()
	for i, g := range cfg.Groups {
		if g.Disabled || &cfg.Groups[i] == scoped || g.Target == model.TargetBlock {
			continue
		}
		if !strings.Contains(raw, compile.DomainTag(g)) {
			continue
		}
		names = dnsRouteGroupNames(names, g, records, ip)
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

// dnsRouteGroupNames adds each name once, even when several answers match the IP.
func dnsRouteGroupNames(names []string, g model.Group, records []domaincache.Record, ip string) []string {
	m := compile.NewDomainMatcher(&model.Config{Groups: []model.Group{g}})
	for _, r := range records {
		if !m.Match(r.Name) {
			continue
		}
		if slices.ContainsFunc(r.Addresses, func(a domaincache.Address) bool { return a.IP == ip }) {
			names = appendUnique(names, r.Name)
		}
	}
	return names
}

// Called after Apply/rollback is finished, never while the old engine still uses its files.
func (d *Daemon) cleanDNSFilesLocked() {
	keep := compile.DNSRuleSets(d.cfg, nil)
	d.pruneRuleSetFiles(func(_ int, name string) bool {
		_, active := keep[name]
		return !active && compile.IsDNSRuleSetFilename(name)
	})
}
