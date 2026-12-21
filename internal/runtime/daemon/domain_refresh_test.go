package daemon

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func dnsDiagnosticRecord(name string, ips ...string) domaincache.Record {
	r := domaincache.Record{Name: name}
	for _, ip := range ips {
		r.Addresses = append(r.Addresses, domaincache.Address{IP: ip})
	}
	return r
}

func TestDNSRouteNoteDiagnosticsRegression(t *testing.T) {
	const ip, other = "203.0.113.1", "203.0.113.2"
	cfg := &model.Config{OpenWrtScope: &model.OpenWrtScope{Group: "scope"}, Groups: []model.Group{
		{Name: "selected", Target: "direct", Entries: []string{"route.test"}},
		{Name: "second", Target: "vpn", Entries: []string{"second.test", "a.route.test"}},
		{Name: "scope", Target: "vpn", Entries: []string{"scope.test"}},
		{Name: "off", Target: "vpn", Disabled: true, Entries: []string{"off.test"}},
		{Name: "blocked", Target: "block", Entries: []string{"blocked.test"}},
	}}
	records := []domaincache.Record{
		dnsDiagnosticRecord("z.route.test", ip),
		dnsDiagnosticRecord("m.route.test", ip),
		dnsDiagnosticRecord("a.route.test", "203.0.113.8", ip, ip),
		dnsDiagnosticRecord("a.route.test", ip),
		dnsDiagnosticRecord("c.route.test", ip),
		dnsDiagnosticRecord("b.route.test", other),
		dnsDiagnosticRecord("q.route.test", ip),
		dnsDiagnosticRecord("second.test", ip),
		dnsDiagnosticRecord("scope.test", other),
		dnsDiagnosticRecord("off.test", other),
		dnsDiagnosticRecord("blocked.test", other),
		dnsDiagnosticRecord("notroute.test", ip),
	}
	selected := compile.DomainTag(cfg.Groups[0])
	second := compile.DomainTag(cfg.Groups[1])
	ignored := compile.DomainTag(cfg.Groups[2]) + "," + compile.DomainTag(cfg.Groups[3]) + "," + compile.DomainTag(cfg.Groups[4])
	const ambiguity = " · ambiguous IP, using group order"
	for _, tt := range []struct {
		name, raw, ip, want string
		cfg                 *model.Config
	}{
		{"missing configuration", selected, ip, "", nil},
		{"not a DNS rule", "direct", ip, "", cfg},
		{"unknown DNS rule still reports ambiguity", "dns-unknown", ip, " · DNS: " + ambiguity, cfg},
		{"embedded tag sorts and limits unique names", "rule [" + selected + "]", ip, " · DNS: a.route.test, c.route.test, m.route.test, q.route.test, …" + ambiguity, cfg},
		{"exact address and nonambiguous result", selected, other, " · DNS: b.route.test", cfg},
		{"other tag has distinct names", second, ip, " · DNS: a.route.test, second.test" + ambiguity, cfg},
		{"ignored group tags", ignored, other, " · DNS: ", cfg},
		{"no matching address", selected, "203.0.113.3", " · DNS: ", cfg},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, dnsRouteNote(tt.cfg, records, tt.raw, tt.ip), "journal note")
		})
	}
	t.Run("deduplicates across tags without truncating four unique names", func(t *testing.T) {
		four := []domaincache.Record{
			dnsDiagnosticRecord("q.route.test", ip),
			dnsDiagnosticRecord("a.route.test", ip),
			dnsDiagnosticRecord("second.test", ip),
			dnsDiagnosticRecord("c.route.test", ip),
		}
		const want = " · DNS: a.route.test, c.route.test, q.route.test, second.test" + ambiguity
		require.Equal(t, want, dnsRouteNote(cfg, four, selected+","+second, ip), "journal note")
	})
	t.Run("distinct rule sets with one display label", func(t *testing.T) {
		cfg, err := model.Parse([]byte(`
groups:
  - {name: same, target: direct, entries: [route.test]}
  - {name: same, target: direct, entries: [a.route.test]}
`))
		require.NoError(t, err)
		records := []domaincache.Record{dnsDiagnosticRecord("a.route.test", ip)}
		raw := compile.DomainTag(cfg.Groups[0])
		const want = " · DNS: a.route.test"
		require.Equal(t, want, dnsRouteNote(cfg, records, raw, ip), "journal note")
	})
}

func TestDNSDomainConflictDiagnosticsRegression(t *testing.T) {
	const shared, solo, duplicate, excluded = "203.0.113.4", "203.0.113.5", "203.0.113.6", "203.0.113.7"
	replica := model.Group{Name: "replica", Target: "direct", Entries: []string{"duplicate.test"}}
	cfg := &model.Config{OpenWrtScope: &model.OpenWrtScope{Group: "scope"}, Groups: []model.Group{
		{Name: "zeta", Target: "direct", Entries: []string{"alpha.test", "beta.test", "ordinary.test"}},
		{Name: "alpha", Target: "vpn", Entries: []string{"alpha.test"}},
		replica,
		replica,
		{Name: "scope", Target: "vpn", Entries: []string{"ignored.test"}},
		{Name: "disabled", Target: "vpn", Disabled: true, Entries: []string{"ignored.test"}},
		{Name: "geo", Target: "vpn", Countries: []string{"US"}, Entries: []string{"ignored.test"}},
		{Name: "udp", Target: "vpn", UDPPorts: []string{"53"}, Entries: []string{"ignored.test"}},
		{Name: "blocked", Target: "block", Entries: []string{"ignored.test"}},
	}}
	records := []domaincache.Record{
		dnsDiagnosticRecord("z.beta.test", shared, shared, solo),
		dnsDiagnosticRecord("a.alpha.test", shared),
		dnsDiagnosticRecord("z.beta.test", shared),
		dnsDiagnosticRecord("ordinary.test", excluded),
		dnsDiagnosticRecord("ignored.test", excluded),
		dnsDiagnosticRecord("duplicate.test", duplicate),
		dnsDiagnosticRecord("notalpha.test", shared),
	}
	want := map[string][]string{shared: {"zeta · z.beta.test", "zeta · a.alpha.test", "alpha · a.alpha.test"}}
	require.Equal(t, map[string][]string{}, domainConflicts(nil, records), "missing configuration conflicts")
	got := domainConflicts(cfg, records)
	require.Equal(t, want, got, "conflicts")
	got[shared][0] = "changed by caller"
	delete(got, shared)
	require.Equal(t, want, domainConflicts(cfg, records), "caller changes affected later conflicts")

	// Distinct tags may produce the same diagnostic label; still emit it once.
	sameLabel := &model.Config{Groups: []model.Group{
		{Name: "same", Target: "direct", Entries: []string{"alpha.test"}},
		{Name: "same", Target: "vpn", Entries: []string{"alpha.test"}},
	}}
	want = map[string][]string{shared: {"same · a.alpha.test"}}
	require.Equal(t, want, domainConflicts(sameLabel, records), "same-label conflicts")
}

func domainRefreshReplyFixture(t *testing.T) (*Daemon, *model.Config) {
	t.Helper()
	cfg := &model.Config{Groups: []model.Group{
		{Name: "routes", Target: "direct", Entries: []string{"applied.test"}},
	}}
	// No configured upstreams, fallback, listeners, daemon startup or engine.
	d := &Daemon{
		cfg: cfg,
		opt: Options{RuleSetDir: t.TempDir()},
		domainRuntime: domainRuntime{
			domains:      domaincache.New(time.Now),
			domainSlots:  make(chan struct{}, 1),
			domainWake:   make(chan struct{}, 1),
			domainUrgent: make(chan struct{}, 1),
		},
	}
	d.live.Store(cfg)
	return d, cfg
}

func domainRefreshReplyAwait[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		require.FailNow(t, "timed out waiting for fixture event")
		var zero T
		return zero
	}
}

type domainRefreshReplyResult struct {
	status DomainStatus
	err    error
}

func domainRefreshReplyStart(d *Daemon, ctx context.Context, names []string, preview bool) <-chan domainRefreshReplyResult {
	done := make(chan domainRefreshReplyResult, 1)
	go func() {
		status, err := d.RefreshDomains(ctx, names, preview)
		done <- domainRefreshReplyResult{status, err}
	}()
	return done
}

// With no generation, the first Done call gates admission. The query
// checks the deadline only after a worker has acquired a slot.
type domainRefreshReplyAdmission struct {
	context.Context
	once       sync.Once
	ready      chan struct{}
	resume     chan struct{}
	onDeadline func()
}

func (c *domainRefreshReplyAdmission) Done() <-chan struct{} {
	c.once.Do(func() {
		close(c.ready)
		<-c.resume
	})
	return c.Context.Done()
}

func (c *domainRefreshReplyAdmission) Deadline() (time.Time, bool) {
	if c.onDeadline != nil {
		c.onDeadline()
	}
	return c.Context.Deadline()
}

func TestPrepareDomainRefreshNamesKeepsFirstOccurrence(t *testing.T) {
	cfg := &model.Config{Groups: []model.Group{
		{Name: "routes", Target: model.TargetDirect, Entries: []string{"applied.test"}},
	}}
	input := []string{"ZETA.Applied.TEST.", "zeta.applied.test", "ALPHA.applied.test.", "ZETA.Applied.TEST."}
	want := []string{"zeta.applied.test", "alpha.applied.test"}
	got, err := prepareDomainRefreshNames(cfg, input, false)
	require.NoError(t, err)
	require.Equal(t, want, got, "prepared names")
}

func TestDomainRefreshBatchRegression(t *testing.T) {
	t.Run("validation precedes resolution", func(t *testing.T) {
		for _, tc := range []struct {
			name, want string
			names      []string
			stopped    bool
			preview    bool
		}{
			{name: "empty stopped", want: "between 1 and 100", stopped: true},
			{name: "raw limit accepts exactly 100 names", want: "not running", names: make([]string, 100), stopped: true},
			{name: "raw limit before deduplication", want: "between 1 and 100", names: make([]string, 101)},
			{name: "stopped before parse", want: "not running", names: []string{"192.0.2.1"}, stopped: true},
			{name: "parse before launching valid prefix", want: "invalid domain: 192.0.2.1", names: []string{"applied.test", "192.0.2.1"}, preview: true},
			{name: "scope before later parse", want: "not in the applied list: draft.test", names: []string{"DRAFT.TEST.", "192.0.2.1"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				d, _ := domainRefreshReplyFixture(t)
				if tc.stopped {
					d.live.Store(nil)
				}
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				st, err := d.RefreshDomains(ctx, tc.names, tc.preview)
				require.ErrorContains(t, err, tc.want, "status=%+v", st)
				require.Equal(t, DomainStatus{}, st)
				require.Empty(t, d.domainSlots, "rejected batch consumed a slot")
				require.Empty(t, d.domainWake, "rejected batch woke the scheduler")
				require.Empty(t, d.domains.Snapshot(nil), "rejected batch reached the cache")
			})
		}
	})

	t.Run("preview failures are local; applied errors retain and publish live addresses", func(t *testing.T) {
		d, _ := domainRefreshReplyFixture(t)
		d.resetDomainGeneration()
		t.Cleanup(d.domainGeneration.Load().cancel)
		now := time.Now().Add(-time.Second)
		const name, ip = "applied.test", "192.0.2.8"
		d.observeDomain(name, dnsAnswer(name+".", 300, ip), now)
		preview, err := d.RefreshDomains(t.Context(), []string{"DRAFT.TEST.", "draft.test # duplicate"}, true)
		require.NoError(t, err, "preview = %+v", preview)
		require.Equal(t, "preview", preview.Application, "preview = %+v", preview)
		require.NotNil(t, preview.Conflicts, "preview = %+v", preview)
		require.True(t, preview.WrittenAt.IsZero(), "preview = %+v", preview)
		require.Len(t, preview.Records, 1, "preview = %+v", preview)
		require.Equal(t, "draft.test", preview.Records[0].Name, "preview = %+v", preview)
		require.Equal(t, "DNS: SERVFAIL", preview.Records[0].Error, "preview = %+v", preview)
		require.Empty(t, preview.Records[0].Addresses, "preview = %+v", preview)
		liveSnap := d.domains.Snapshot(nil)
		require.Len(t, liveSnap, 1, "preview reached the live cache: %+v", liveSnap)
		require.Equal(t, name, liveSnap[0].Name, "preview reached the live cache: %+v", liveSnap)
		require.Empty(t, liveSnap[0].Error, "preview reached the live cache: %+v", liveSnap)
		files, err := os.ReadDir(d.opt.RuleSetDir)
		require.NoError(t, err, "preview touched publication: %v", files)
		require.Empty(t, files, "preview touched publication")
		live, err := d.RefreshDomains(t.Context(), []string{"APPLIED.TEST."}, false)
		require.NoError(t, err, "applied refresh = %+v", live)
		require.Equal(t, "files_written_reload_pending", live.Application, "applied refresh = %+v", live)
		require.False(t, live.WrittenAt.IsZero(), "applied refresh = %+v", live)
		require.Len(t, live.Records, 1, "applied refresh = %+v", live)
		require.Equal(t, name, live.Records[0].Name, "applied refresh = %+v", live)
		require.Equal(t, "DNS: SERVFAIL", live.Records[0].Error, "applied refresh = %+v", live)
		r := live.Records[0]
		require.Len(t, r.Addresses, 1, "failed refresh lost or retimestamped the observed address: %+v", r)
		require.Equal(t, ip, r.Addresses[0].IP, "failed refresh lost or retimestamped the observed address: %+v", r)
		require.True(t, r.CheckedAt.Equal(now), "failed refresh lost or retimestamped the observed address: %+v", r)
		require.True(t, r.AttemptedAt.After(now), "failed refresh lost or retimestamped the observed address: %+v", r)
		domainRefreshReplyCheckFile(t, d, `{"rules":[{"ip_cidr":["192.0.2.8/32"]}],"version":3}`)
		require.Empty(t, d.domainSlots, "refresh did not return its slot")
		require.Len(t, d.domainWake, 1, "refresh did not signal the scheduler")
	})

	t.Run("cancellation does not take or return someone else's slot", func(t *testing.T) {
		d, _ := domainRefreshReplyFixture(t)
		d.domainSlots <- struct{}{}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		gate := &domainRefreshReplyAdmission{Context: ctx, ready: make(chan struct{}), resume: make(chan struct{})}
		resume := sync.OnceFunc(func() { close(gate.resume) })
		defer resume()
		done := domainRefreshReplyStart(d, gate, []string{"applied.test"}, false)
		domainRefreshReplyAwait(t, gate.ready)
		cancel()
		resume()
		got := domainRefreshReplyAwait(t, done)
		require.ErrorIs(t, got.err, context.Canceled, "canceled admission changed state: %+v", got)
		require.Equal(t, DomainStatus{}, got.status, "canceled admission changed state: %+v", got)
		require.Len(t, d.domainSlots, 1, "canceled admission changed state: %+v", got)
		require.Empty(t, d.domainWake, "canceled admission changed state: %+v", got)
		require.Empty(t, d.domains.Snapshot(nil), "canceled admission changed state: %+v", got)
	})

	t.Run("replacement stays the error when admitted work is canceled", func(t *testing.T) {
		d, _ := domainRefreshReplyFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		gate := &domainRefreshReplyAdmission{
			Context: ctx, ready: make(chan struct{}), resume: make(chan struct{}),
			onDeadline: cancel,
		}
		resume := sync.OnceFunc(func() { close(gate.resume) })
		defer resume()
		done := domainRefreshReplyStart(d, gate, []string{"one.applied.test", "two.applied.test"}, false)
		domainRefreshReplyAwait(t, gate.ready)
		d.live.Store(&model.Config{})
		resume()
		got := domainRefreshReplyAwait(t, done)
		require.EqualError(t, got.err, "configuration changed", "replacement lost priority: %+v", got)
		require.Equal(t, DomainStatus{}, got.status, "replacement lost priority: %+v", got)
		require.ErrorIs(t, ctx.Err(), context.Canceled, "the admitted worker did not cancel its context")
		require.Empty(t, d.domainSlots, "replacement returned before the admitted canceled worker's cleanup")
		require.Len(t, d.domainWake, 1, "replacement returned before the admitted canceled worker's cleanup")
		require.Empty(t, d.domains.Snapshot(nil), "replacement returned before the admitted canceled worker's cleanup")
	})
}

func domainRefreshReplyCheckFile(t *testing.T, d *Daemon, want string) {
	t.Helper()
	files, err := os.ReadDir(d.opt.RuleSetDir)
	require.NoError(t, err, "rule files = %v", files)
	require.Len(t, files, 1, "rule files = %v", files)
	data, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, files[0].Name()))
	require.NoError(t, err)
	require.Equal(t, want, string(data), "rule file")
}

func TestDomainReplyPublicationRegression(t *testing.T) {
	t.Run("only matched names reach observation", func(t *testing.T) {
		d, cfg := domainRefreshReplyFixture(t)
		now := time.Now()
		missing := d.observeDomainReply("applied.test.", dnsAnswer("applied.test.", 300, "192.0.2.10"), now)
		d.domainFallback.Store(compile.NewDNSFallbackMatcher(cfg))
		unmatched := d.observeDomainReply("unapplied.test.", dnsAnswer("unapplied.test.", 300, "192.0.2.11"), now)
		require.Nil(t, missing.Check, "unmatched reply was observed, checked, or published")
		require.Nil(t, missing.Publish, "unmatched reply was observed, checked, or published")
		require.Nil(t, unmatched.Check, "unmatched reply was observed, checked, or published")
		require.Nil(t, unmatched.Publish, "unmatched reply was observed, checked, or published")
		require.Empty(t, d.domains.Snapshot(nil), "unmatched reply was observed, checked, or published")
		require.Empty(t, d.domainWake, "unmatched reply was observed, checked, or published")
		require.Empty(t, d.domainUrgent, "unmatched reply was observed, checked, or published")
	})

	t.Run("empty zero TTL and over-limit are distinct outcomes", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			count int
			ttl   uint32
			check bool
		}{
			{name: "empty", ttl: 300},
			{name: "zero TTL has a check but cannot publish", count: 1, check: true},
			{name: "33 addresses are rejected without publication", count: 33, ttl: 300, check: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				d, cfg := domainRefreshReplyFixture(t)
				d.domainFallback.Store(compile.NewDNSFallbackMatcher(cfg))
				msg := new(dns.Msg)
				for i := 1; i <= tc.count; i++ {
					msg.Answer = append(msg.Answer, dnsAnswer("applied.test.", tc.ttl, fmt.Sprintf("192.0.2.%d", i)).Answer[0])
				}
				route := d.observeDomainReply("applied.test.", msg, time.Now())
				require.Equal(t, tc.check, route.Check != nil, "unexpected answer route: check=%v publish=%v", route.Check != nil, route.Publish != nil)
				if route.Check != nil {
					require.False(t, route.Check(), "unexpected answer route: check=%v publish=%v", route.Check != nil, route.Publish != nil)
				}
				require.Nil(t, route.Publish, "unexpected answer route: check=%v publish=%v", route.Check != nil, route.Publish != nil)
			})
		}
	})

	t.Run("first answer publication is deferred coalesced and revision-aware", func(t *testing.T) {
		d, cfg := domainRefreshReplyFixture(t)
		d.domainFallback.Store(compile.NewDNSFallbackMatcher(cfg))
		const name, ip = "applied.test", "192.0.2.15"
		now := time.Now().Add(-time.Second)
		msg := dnsAnswer(name+".", 300, ip)
		route := d.observeDomainReply(name+".", msg, now)
		require.NotNil(t, route.Check, "missing rule sets should deny admission and offer deferred publication")
		require.False(t, route.Check(), "missing rule sets should deny admission and offer deferred publication")
		require.NotNil(t, route.Publish, "missing rule sets should deny admission and offer deferred publication")
		require.Empty(t, d.domainUrgent, "missing rule sets should deny admission and offer deferred publication")
		live := d.Domains()
		require.Len(t, live.Records, 1, "matched observation was not recorded: %+v", live)
		r := live.Records[0]
		require.Equal(t, name, r.Name, "observation did not retain the wire receipt and address: %+v", r)
		require.Equal(t, "observed", r.Source, "observation did not retain the wire receipt and address: %+v", r)
		require.True(t, r.ObservedAt.Equal(now), "observation did not retain the wire receipt and address: %+v", r)
		require.Len(t, r.Addresses, 1, "observation did not retain the wire receipt and address: %+v", r)
		require.Equal(t, ip, r.Addresses[0].IP, "observation did not retain the wire receipt and address: %+v", r)
		require.True(t, r.Addresses[0].ExpiresAt.Equal(now.Add(300*time.Second)), "observation did not retain the wire receipt and address: %+v", r)
		var calls sync.WaitGroup
		for range 8 {
			calls.Go(route.Publish)
		}
		calls.Wait()
		require.Len(t, d.domainUrgent, 1, "first answer did not request publication")
		<-d.domainUrgent
		route.Publish()
		require.Empty(t, d.domainUrgent, "same outstanding request queued another wake")
		require.True(t, d.flushDomains(), "pending rule publication failed")
		domainRefreshReplyCheckFile(t, d, `{"rules":[{"ip_cidr":["192.0.2.15/32"]}],"version":3}`)
		d.domainFirstQueued.Store(false) // Simulate the scheduler retiring its request.
		route.Publish()
		require.Empty(t, d.domainUrgent, "an already published revision queued a wake")
		next := d.observeDomainReply(name+".", dnsAnswer(name+".", 300, "192.0.2.16"), now.Add(time.Second))
		require.NotNil(t, next.Publish, "a new cacheable revision lost its publish callback")
		next.Publish()
		require.Len(t, d.domainUrgent, 1, "an already published callback claimed the next revision's wake")
	})
}

func TestDomainSchedulerUrgentWriteRespectsRetryFloor(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sets")
	require.NoError(t, os.Mkdir(dir, 0o700))
	synctest.Test(t, func(t *testing.T) {
		const name, oldIP, newIP = "floor.test", "203.0.113.1", "203.0.113.2"
		d := New(Options{RuleSetDir: dir})
		cfg := &model.Config{Groups: []model.Group{{Name: "floor", Target: "direct", Entries: []string{name}}}}
		d.live.Store(cfg)
		d.cfg = cfg
		for range cap(d.domainSlots) {
			d.domainSlots <- struct{}{}
		}
		d.domains.Observe(name, dnsAnswer(name+".", 300, oldIP), "observed")

		ctx, cancel := context.WithCancel(t.Context())
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			d.runDomains(ctx)
		}()
		defer func() { cancel(); <-stopped }()
		synctest.Wait()
		file := filepath.Join(dir, compile.DomainTag(cfg.Groups[0])+".json")
		ruleSet := func() string {
			t.Helper()
			raw, err := os.ReadFile(file)
			require.NoError(t, err)
			return string(raw)
		}
		require.Contains(t, ruleSet(), oldIP, "initial write missed %s", oldIP)
		parked := dir + ".parked"
		require.NoError(t, os.Rename(dir, parked))
		require.NoError(t, os.WriteFile(dir, nil, 0o600))

		// An expiry inside the ordinary coalescing interval may force an
		// immediate attempt, even with no resolver slot available.
		time.Sleep(50 * time.Millisecond)
		d.domains.Observe(name, dnsAnswer(name+".", 300, newIP), "observed")
		d.requestDomainPublication(time.Now().Add(25 * time.Millisecond))
		synctest.Wait()
		require.NotEmpty(t, d.Domains().Error, "urgent deadline did not trigger an immediate write attempt")
		require.NoError(t, os.Remove(dir))
		require.NoError(t, os.Rename(parked, dir))

		// The same kind of urgent request must not bypass a failed-write floor.
		d.requestDomainPublication(time.Now().Add(25 * time.Millisecond))
		synctest.Wait()
		time.Sleep(124 * time.Millisecond)
		synctest.Wait()
		require.NotContains(t, ruleSet(), newIP, "urgent request retried before the 125 ms failed-write floor")
		time.Sleep(time.Millisecond)
		synctest.Wait()
		require.Contains(t, ruleSet(), newIP, "retry at the failed-write floor missed %s", newIP)
		require.Empty(t, d.Domains().Error, "successful retry did not clear the write error")
	})
}

func TestDomainSchedulerReissuesCanceledLookupInNewGeneration(t *testing.T) {
	const name = "turnover.test"
	listen := func() net.PacketConn {
		t.Helper()
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	awaitQuery := func(upstream string, conn net.PacketConn) {
		t.Helper()
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
		var wire [512]byte
		n, _, err := conn.ReadFrom(wire[:])
		require.NoError(t, err, "%s upstream did not receive a lookup for %s", upstream, name)
		var q dns.Msg
		require.NoError(t, q.Unpack(wire[:n]))
		require.Len(t, q.Question, 1, "unexpected scheduler query: %+v", q.Question)
		require.Equal(t, name+".", q.Question[0].Name, "unexpected scheduler query: %+v", q.Question)
		require.Equal(t, uint16(dns.TypeA), q.Question[0].Qtype, "unexpected scheduler query: %+v", q.Question)
	}
	d := New(Options{RuleSetDir: t.TempDir()})
	install := func(conn net.PacketConn) {
		cfg := &model.Config{Groups: []model.Group{{Name: "turnover", Target: "direct", Entries: []string{name}}}}
		cfg.DNS.Upstreams = []string{"udp://" + conn.LocalAddr().String()}
		d.mu.Lock()
		d.cfg = cfg
		d.live.Store(cfg)
		d.resetDomainGeneration()
		d.mu.Unlock()
		d.wakeDomains()
	}
	old, current := listen(), listen()
	install(old)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		d.runDomains(ctx)
	}()
	t.Cleanup(func() {
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			assert.Fail(t, "scheduler failed to stop")
		}
	})

	// Do not reply: the new generation must cancel and free the old same-name
	// attempt, then query its own upstream without waiting for a wire timeout.
	awaitQuery("old", old)
	install(current)
	awaitQuery("current", current)
	cancel()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "scheduler did not stop with a DNS query pending")
	}
	require.Empty(t, d.Domains().Records, "canceled lookups stored cache records")
	require.Empty(t, d.domainSlots, "scheduler shutdown leaked resolver slots")
	res, ok := d.domains.Reserve(name, false)
	require.True(t, ok, "scheduler shutdown leaked the name reservation")
	d.domains.Release(res)
}
