package daemon

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/require"
)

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
