package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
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
// with the publication counters observed under the same locks.
type domainView struct {
	records    []domaincache.Record
	revision   uint64
	promotions uint64
}

// domainConfigIndex caches configuration-derived domain structures for one
// immutable *model.Config and *model.LocalDNS snapshot so periodic scheduler
// scans and flushes do not re-parse configured group entries.
type domainConfigIndex struct {
	cfg           *model.Config
	localPtr      *model.LocalDNS
	local         model.LocalDNS
	matcher       *compile.DomainMatcher
	names         []string
	configuredSet map[string]bool
	dnsRuleFiles  map[string]bool
}

func (idx *domainConfigIndex) match(name string) bool {
	if _, ok := idx.local.Lookup(name); ok {
		return false
	}
	return idx.matcher.Match(name)
}

func buildDomainConfigIndex(cfg *model.Config) *domainConfigIndex {
	return buildDomainConfigIndexWithLocal(cfg, nil, cfg.DNS.LocalDNS())
}

func buildDomainConfigIndexWithLocal(cfg *model.Config, localPtr *model.LocalDNS, local model.LocalDNS) *domainConfigIndex {
	rawNames := compile.DomainNames(cfg)
	names := make([]string, 0, len(rawNames))
	configuredSet := make(map[string]bool, len(rawNames))
	for _, name := range rawNames {
		if _, ok := local.Lookup(name); ok {
			continue
		}
		names = append(names, name)
		configuredSet[domaincache.Normalize(name)] = true
	}
	return &domainConfigIndex{
		cfg:           cfg,
		localPtr:      localPtr,
		local:         local,
		matcher:       compile.NewDomainMatcher(cfg),
		names:         names,
		configuredSet: configuredSet,
		dnsRuleFiles:  compile.DNSRuleSetFilenames(cfg),
	}
}

func (d *Daemon) domainIndexFor(cfg *model.Config) *domainConfigIndex {
	if cfg == nil {
		return nil
	}
	localPtr := d.localDNS.Load()
	if idx := d.domainIndex.Load(); idx != nil && idx.cfg == cfg && idx.localPtr == localPtr {
		return idx
	}
	local := cfg.DNS.LocalDNS()
	if localPtr != nil {
		local = *localPtr
	}
	idx := buildDomainConfigIndexWithLocal(cfg, localPtr, local)
	d.domainIndex.Store(idx)
	return idx
}

func (d *Daemon) domainView() domainView {
	cfg := d.live.Load()
	if cfg == nil {
		return domainView{}
	}
	return d.domainViewWith(d.domainIndexFor(cfg).matcher)
}

// domainViewWith projects the cache through an already-built matcher.
func (d *Daemon) domainViewWith(matcher *compile.DomainMatcher) domainView {
	projection := d.domains.Projection(nil)
	records := projection.Records
	local := d.activeLocalDNS()
	out := records[:0]
	for _, r := range records {
		if _, ok := local.Lookup(r.Name); !ok && matcher.Match(r.Name) {
			out = append(out, r)
		}
	}
	return domainView{records: out, revision: projection.Revision, promotions: projection.Promotions}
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
	ok, wrote := d.writeDNSFilesLocked()
	if !ok {
		return false
	}
	dnsDir := d.dnsRuleSetDir()
	now := time.Now()
	d.domainMu.Lock()
	needClean := d.domainError == "" && (wrote || (d.domainCleanedCfg != d.cfg && (d.domainCleanRetryDir != dnsDir || !now.Before(d.domainCleanRetryAt))))
	d.domainMu.Unlock()
	if needClean {
		if d.cleanDNSFilesLocked() {
			d.domainMu.Lock()
			d.domainCleanedCfg = d.cfg
			d.domainCleanRetryDir = ""
			d.domainCleanRetryAt = time.Time{}
			d.domainMu.Unlock()
		} else {
			d.domainMu.Lock()
			d.domainCleanRetryDir = dnsDir
			d.domainCleanRetryAt = now.Add(domainCleanRetryCooldown)
			d.domainMu.Unlock()
		}
	}
	return true
}

// writeDNSLocked writes changed DNS fallback sets while d.mu is held, and records
// write progress under domainMu. Promotion deadlines are acknowledged only
// after the files reflect them; a failed write leaves them pending.
func (d *Daemon) writeDNSLocked() bool {
	ok, _ := d.writeDNSFilesLocked()
	return ok
}

// domainPublishedFilesExistLocked reports whether every DNS rule-set file from
// the previous publication still exists in a volatile DNSRuleSetDir. Requires domainMu.
func (d *Daemon) domainPublishedFilesExistLocked(dnsDir string) bool {
	if d.opt.DNSRuleSetDir == "" {
		return true
	}
	for _, name := range d.domainPublishedFiles {
		if _, err := os.Stat(filepath.Join(dnsDir, name)); err != nil {
			return false
		}
	}
	return true
}

func (d *Daemon) writeDNSFilesLocked() (ok, wrote bool) {
	// Apply publishes before the live view advances, so follow d.cfg here.
	rev, prom := d.domains.PublicationState()
	localPtr := d.localDNS.Load()
	dnsDir := d.dnsRuleSetDir()
	d.domainMu.Lock()
	if d.domainError == "" && d.domainPublishedCfg == d.cfg && d.domainPublishedLocal == localPtr && d.domainFingerprint != nil && d.domainPublished.Load() == rev && d.domainPublishedFilesExistLocked(dnsDir) {
		d.domainMu.Unlock()
		d.domains.AcknowledgePromotions(prom)
		return true, false
	}
	d.domainMu.Unlock()

	idx := d.domainIndexFor(d.cfg)
	view := d.domainViewWith(idx.matcher)
	sets := compile.DNSRuleSets(d.cfg, recordsMap(view.records))
	fingerprint, _ := json.Marshal(sets)
	d.domainMu.Lock()
	if bytes.Equal(fingerprint, d.domainFingerprint) && d.domainError == "" && d.domainPublishedFilesExistLocked(dnsDir) {
		d.domainPublished.Store(view.revision)
		d.domainPublishedCfg = d.cfg
		d.domainPublishedLocal = localPtr
		d.domainMu.Unlock()
		d.domains.AcknowledgePromotions(view.promotions)
		return true, false
	}
	d.domainCleanedCfg = nil
	if len(sets) > 0 {
		if err := os.MkdirAll(dnsDir, 0o755); err != nil {
			d.domainError = err.Error()
			d.domainMu.Unlock()
			return false, false
		}
	} else if d.opt.DNSRuleSetDir != "" {
		// Best-effort creation when no DNS rule-sets are needed so legacy
		// cleanup still sees a writable runtime directory without breaking
		// configs that have zero active DNS groups.
		_ = os.MkdirAll(dnsDir, 0o755)
	}
	publishedFiles := make([]string, 0, len(sets))
	for name, raw := range sets {
		if err := writeFile(dnsDir, name, raw, 0o644); err != nil {
			d.domainError = err.Error()
			d.domainMu.Unlock()
			return false, false
		}
		publishedFiles = append(publishedFiles, name)
	}
	d.domainFingerprint = fingerprint
	d.domainPublishedFiles = publishedFiles
	d.domainWritten = time.Now()
	d.domainError = ""
	d.domainPublished.Store(view.revision)
	d.domainPublishedCfg = d.cfg
	d.domainPublishedLocal = localPtr
	d.domainMu.Unlock()
	d.domains.AcknowledgePromotions(view.promotions)
	return true, true
}

const (
	// maxDomainsPerRefresh bounds one API refresh request; the background
	// scheduler dispatches at most one name per free resolver slot.
	maxDomainsPerRefresh = 100
	// domainRetryFloor spaces initial retries after a failed or empty answer.
	domainRetryFloor = 30 * time.Second
	// domainRetryCap caps exponential retry backoff for repeated failed or empty answers.
	domainRetryCap = 5 * time.Minute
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
	// domainCleanRetryCooldown rate-limits repeated cleanup retries and warnings
	// when a volatile DNS rule-set directory is temporarily inaccessible.
	domainCleanRetryCooldown = time.Minute
)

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
	dnsRouteGen     uint64
	retryDueNow     map[string]struct{}
}

// syncDNSRouteGen notices DNS failover outbound switches and marks currently
// failing entries due immediately without relying on wall-clock comparisons.
// snapshotGen must have been read from domainDNSRouteGen before existing was
// captured so a failover switch racing after ScheduleMetadata cannot advance
// s.dnsRouteGen on a stale snapshot.
func (s *domainScheduler) syncDNSRouteGen(existing map[string]domaincache.ScheduleEntry, snapshotGen uint64) {
	if snapshotGen != s.dnsRouteGen {
		s.dnsRouteGen = snapshotGen
		if s.retryDueNow == nil {
			s.retryDueNow = make(map[string]struct{})
		}
		for name, r := range existing {
			if domainRefreshRetry(r) {
				s.retryDueNow[name] = struct{}{}
			}
		}
	}
	for name := range s.retryDueNow {
		if r, ok := existing[name]; !ok || !domainRefreshRetry(r) {
			delete(s.retryDueNow, name)
		}
	}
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
// Only an admission pass needs per-record scheduling metadata.
func (s *domainScheduler) scan(ctx context.Context) time.Duration {
	now := time.Now()
	cfg, gen, core := s.d.domainState()
	freeBefore := s.freeSlots()
	if cfg == nil {
		s.publication.pause(now)
		return s.publication.wait()
	}
	s.updateResolver(cfg, gen, core)
	idx := s.d.domainIndexFor(cfg)
	var existing map[string]domaincache.ScheduleEntry
	var deadlines domaincache.Deadlines
	var routeGen uint64
	if freeBefore > 0 {
		routeGen = s.d.domainDNSRouteGen.Load()
		existing, deadlines = s.d.domains.ScheduleMetadata(idx.match)
	} else {
		deadlines = s.d.domains.DeadlineMetadata(idx.match)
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
		routeGen = s.d.domainDNSRouteGen.Load()
		existing, _ = s.d.domains.ScheduleMetadata(idx.match)
	}
	return s.scheduleRefreshes(ctx, idx, existing, routeGen, free, wait)
}

func (s *domainScheduler) scheduleRefreshes(ctx context.Context, idx *domainConfigIndex, existing map[string]domaincache.ScheduleEntry, routeGen uint64, free int, wait time.Duration) time.Duration {
	now := time.Now()
	names := refreshScheduleNames(idx, existing, now)
	if s.shouldReclaim(names, existing, now) {
		if !s.d.retainScheduled(s.generation, idx) {
			return wait
		}
		s.nextReclaim = time.Now().Add(domainFlushInterval)
		var deadlines domaincache.Deadlines
		routeGen = s.d.domainDNSRouteGen.Load()
		existing, deadlines = s.d.domains.ScheduleMetadata(idx.match)
		s.publication.openingAt, s.publication.openingUntil = deadlines.OpeningAt, deadlines.OpeningUntil
		now = time.Now()
		if at := s.publication.openingWriteAt(now); !at.IsZero() {
			wait = max(0, min(wait, time.Until(at)))
		}
	}
	if s.d.domainDNSRouteGen.Load() != routeGen {
		routeGen = s.d.domainDNSRouteGen.Load()
		existing, _ = s.d.domains.ScheduleMetadata(idx.match)
		now = time.Now()
		names = refreshScheduleNames(idx, existing, now)
	}

	s.syncDNSRouteGen(existing, routeGen)
	s.dispatch(ctx, names, existing, free, now)
	for _, name := range names {
		if _, busy := s.inflight[name]; busy {
			continue
		}
		if at := domainRefreshAtFor(name, existing[name], s.retryDueNow); at.After(now) {
			wait = min(wait, at.Sub(now))
		}
	}
	// The admission scan can outlast the write deadline.
	return min(wait, s.publication.wait())
}

// shouldReclaim lets a replacement configuration reclaim inactive cache slots
// before paced admission would queue new names behind the old records.
func (s *domainScheduler) shouldReclaim(names []string, existing map[string]domaincache.ScheduleEntry, now time.Time) bool {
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
func (s *domainScheduler) dispatch(ctx context.Context, names []string, existing map[string]domaincache.ScheduleEntry, free int, now time.Time) {
	d := s.d
	queue := domainRefreshQueueFor(names, existing, s.inflight, now, s.retryDueNow)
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
		if d.domainGeneration.Load() != gen {
			<-d.domainSlots
			d.domains.Release(res)
			break
		}
		if _, isLocal := d.lookupLocalDNS(name); isLocal {
			<-d.domainSlots
			d.domains.Release(res)
			continue
		}
		if res.TakesSlot() {
			s.lastAdmit = now
		}
		routeGen := d.domainDNSRouteGen.Load()
		delete(s.retryDueNow, name)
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
			if d.domainGeneration.Load() != gen {
				d.domains.Release(res)
				return
			}
			if _, isLocal := d.lookupLocalDNS(name); isLocal {
				d.domains.Release(res)
				return
			}
			msg, errText, receivedAt := queryDomain(qctx, resolver, name)
			d.commitScheduledDomainForRoute(gen, routeGen, res, msg, errText, receivedAt)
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
func (d *Daemon) retainScheduled(gen *domainGeneration, idx *domainConfigIndex) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.domainGeneration.Load() != gen {
		return false
	}
	now := time.Now()
	d.domains.Retain(func(name string, observedAt time.Time, liveClient bool) bool {
		if idx.configuredSet[name] {
			return true
		}
		return (liveClient || domainRecentlyObserved(observedAt, now)) && idx.match(name)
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
func pickSaturatedRefreshes(due []string, existing map[string]domaincache.ScheduleEntry, free int, retryRunning, probeDue bool) ([]string, bool) {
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

// resetDNSRetryBackoffIfTargetLocked clears accumulated retry backoff and wakes
// the domain scheduler when a failover switch changes the active outbound for
// DNS-over-connection.
func (d *Daemon) resetDNSRetryBackoffIfTargetLocked(connID string) {
	if d.cfg == nil || d.cfg.DNS.Route != "connection" || d.cfg.DNS.Connection != connID {
		return
	}
	d.resetDomainRetryBackoff()
}

// resetDomainRetryBackoff clears accumulated failure counts in the domain
// cache, advances the monotonic DNS route generation so currently failing
// entries become immediately due and stale in-flight failures are ignored, and
// wakes the scheduler.
func (d *Daemon) resetDomainRetryBackoff() {
	if d.domains != nil {
		d.domains.ResetBackoff()
	}
	d.domainDNSRouteGen.Add(1)
	d.wakeDomains()
}

// domainRefreshQueue orders due renewals by expiry, ahead of ordinary retries.
func domainRefreshQueue(names []string, existing map[string]domaincache.ScheduleEntry, inflight map[string]bool, now time.Time) []string {
	return domainRefreshQueueFor(names, existing, inflight, now, nil)
}

func domainRefreshQueueFor(names []string, existing map[string]domaincache.ScheduleEntry, inflight map[string]bool, now time.Time, dueNow map[string]struct{}) []string {
	type dueName struct {
		name  string
		at    time.Time
		retry bool
	}
	var due []dueName
	for _, name := range names {
		if _, busy := inflight[name]; busy {
			continue
		}
		r := existing[name]
		if !domainRefreshDueFor(name, r, now, dueNow) {
			continue
		}
		retry := domainRefreshRetry(r)
		at := r.AnswerExpiresAt
		if retry {
			at = domainRefreshAtFor(name, r, dueNow)
		}
		if at.IsZero() {
			at = now // no attempt history: due, but without historical priority
		}
		due = append(due, dueName{name: name, at: at, retry: retry})
	}
	if len(due) == 0 {
		return nil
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

// domainRetryDelay computes exponential backoff for repeated failed or empty
// DNS answers: 30s -> 60s -> 120s -> 240s -> 300s (domainRetryCap).
func domainRetryDelay(failures int) time.Duration {
	delay := domainRetryFloor
	for i := 1; i < failures && delay < domainRetryCap; i++ {
		delay *= 2
	}
	if delay > domainRetryCap {
		return domainRetryCap
	}
	return delay
}

// domainRefreshAt is when a name should be resolved again. A failed or empty
// answer backs off from domainRetryFloor up to domainRetryCap even while cached
// addresses remain routable. A known positive answer uses the latest answer's
// renewal deadline; a missing or zero deadline means the name is due now.
func domainRefreshAt(r domaincache.ScheduleEntry) time.Time {
	return domainRefreshAtFor("", r, nil)
}

func domainRefreshAtFor(name string, r domaincache.ScheduleEntry, dueNow map[string]struct{}) time.Time {
	if r.Error != "" || !r.HadAddresses {
		if r.AttemptedAt.IsZero() {
			return time.Time{}
		}
		if _, due := dueNow[name]; due {
			return time.Time{}
		}
		return r.AttemptedAt.Add(domainRetryDelay(r.ConsecutiveFailures))
	}
	return r.RenewAt
}

// domainRefreshDue reports whether a name has reached its renewal deadline.
func domainRefreshDue(r domaincache.ScheduleEntry, now time.Time) bool {
	return domainRefreshDueFor("", r, now, nil)
}

func domainRefreshDueFor(name string, r domaincache.ScheduleEntry, now time.Time, dueNow map[string]struct{}) bool {
	return !now.Before(domainRefreshAtFor(name, r, dueNow))
}

// pickDomainRefreshes limits a dispatch wave to free slots and keeps one slot for
// a due retry when live records fill it, so short TTLs cannot starve error retries.
func pickDomainRefreshes(due []string, existing map[string]domaincache.ScheduleEntry, free int, retryRunning bool) []string {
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
func domainRefreshRetry(r domaincache.ScheduleEntry) bool {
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

// refreshScheduleNames keeps configured roots and recently observed subdomains
// warm without copying idx.names when no extra subdomains qualify.
func refreshScheduleNames(idx *domainConfigIndex, existing map[string]domaincache.ScheduleEntry, now time.Time) []string {
	var extra []string
	for name, r := range existing {
		if idx.configuredSet[name] || !domainRecentlyObserved(r.ObservedAt, now) {
			continue
		}
		if idx.match(name) {
			extra = append(extra, name)
		}
	}
	if len(extra) == 0 {
		return idx.names
	}
	sort.Strings(extra)
	out := make([]string, 0, len(idx.names)+len(extra))
	out = append(out, idx.names...)
	out = append(out, extra...)
	return out
}

// Called after Apply/rollback is finished, never while the old engine still uses its files.
func (d *Daemon) cleanDNSFilesLocked() bool {
	keep := d.domainIndexFor(d.cfg).dnsRuleFiles
	dnsDir := d.dnsRuleSetDir()
	ok := d.pruneRuleSetFilesIn(dnsDir, func(_ int, name string) bool {
		return !keep[name] && compile.IsDNSRuleSetFilename(name)
	})
	if dnsInfo, err := os.Stat(dnsDir); err == nil && dnsInfo.IsDir() {
		if ruleSetInfo, err := os.Stat(d.opt.RuleSetDir); err == nil && ruleSetInfo.IsDir() && !os.SameFile(dnsInfo, ruleSetInfo) {
			// Prune any legacy dns-*.json left in RuleSetDir from earlier releases.
			if !d.pruneRuleSetFilesIn(d.opt.RuleSetDir, func(_ int, name string) bool {
				return compile.IsDNSRuleSetFilename(name)
			}) {
				ok = false
			}
		}
	}
	return ok
}
