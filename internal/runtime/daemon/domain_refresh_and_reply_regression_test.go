package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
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
		t.Fatal("timed out waiting for fixture event")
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
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("prepared names = %q, err = %v; want %q", got, err, want)
	}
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
				if err == nil || !strings.Contains(err.Error(), tc.want) || !reflect.DeepEqual(st, DomainStatus{}) {
					t.Fatalf("status=%+v err=%v, want zero status and %q", st, err, tc.want)
				}
				if len(d.domainSlots) != 0 || len(d.domainWake) != 0 || len(d.domains.Snapshot(nil)) != 0 {
					t.Fatal("rejected batch consumed a slot, woke the scheduler, or reached the cache")
				}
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
		if err != nil || preview.Application != "preview" || preview.Conflicts == nil || !preview.WrittenAt.IsZero() ||
			len(preview.Records) != 1 || preview.Records[0].Name != "draft.test" ||
			preview.Records[0].Error != "DNS: SERVFAIL" || len(preview.Records[0].Addresses) != 0 {
			t.Fatalf("preview = %+v, %v", preview, err)
		}
		if live := d.domains.Snapshot(nil); len(live) != 1 || live[0].Name != name || live[0].Error != "" {
			t.Fatalf("preview reached the live cache: %+v", live)
		}
		if files, err := os.ReadDir(d.opt.RuleSetDir); err != nil || len(files) != 0 {
			t.Fatalf("preview touched publication: %v, %v", files, err)
		}
		live, err := d.RefreshDomains(t.Context(), []string{"APPLIED.TEST."}, false)
		if err != nil || live.Application != "files_written_reload_pending" || live.WrittenAt.IsZero() ||
			len(live.Records) != 1 || live.Records[0].Name != name || live.Records[0].Error != "DNS: SERVFAIL" {
			t.Fatalf("applied refresh = %+v, %v", live, err)
		}
		r := live.Records[0]
		if len(r.Addresses) != 1 || r.Addresses[0].IP != ip || !r.CheckedAt.Equal(now) || !r.AttemptedAt.After(now) {
			t.Fatalf("failed refresh lost or retimestamped the observed address: %+v", r)
		}
		domainRefreshReplyCheckFile(t, d, `{"rules":[{"ip_cidr":["192.0.2.8/32"]}],"version":3}`)
		if len(d.domainSlots) != 0 || len(d.domainWake) != 1 {
			t.Fatal("refresh did not return its slot or signal the scheduler")
		}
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
		if !errors.Is(got.err, context.Canceled) || !reflect.DeepEqual(got.status, DomainStatus{}) ||
			len(d.domainSlots) != 1 || len(d.domainWake) != 0 || len(d.domains.Snapshot(nil)) != 0 {
			t.Fatalf("canceled admission changed state: %+v", got)
		}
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
		if got.err == nil || got.err.Error() != "configuration changed" || !reflect.DeepEqual(got.status, DomainStatus{}) {
			t.Fatalf("replacement lost priority: %+v", got)
		}
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatal("the admitted worker did not cancel its context")
		}
		if len(d.domainSlots) != 0 || len(d.domainWake) != 1 || len(d.domains.Snapshot(nil)) != 0 {
			t.Fatal("replacement returned before the admitted canceled worker's cleanup")
		}
	})
}

func domainRefreshReplyCheckFile(t *testing.T, d *Daemon, want string) {
	t.Helper()
	files, err := os.ReadDir(d.opt.RuleSetDir)
	if err != nil || len(files) != 1 {
		t.Fatalf("rule files = %v, %v; want one", files, err)
	}
	data, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, files[0].Name()))
	if err != nil || string(data) != want {
		t.Fatalf("rule file = %s, %v; want %s", data, err, want)
	}
}

func TestDomainReplyPublicationRegression(t *testing.T) {
	t.Run("only matched names reach observation", func(t *testing.T) {
		d, cfg := domainRefreshReplyFixture(t)
		now := time.Now()
		missing := d.observeDomainReply("applied.test.", dnsAnswer("applied.test.", 300, "192.0.2.10"), now)
		d.domainFallback.Store(compile.NewDNSFallbackMatcher(cfg))
		unmatched := d.observeDomainReply("unapplied.test.", dnsAnswer("unapplied.test.", 300, "192.0.2.11"), now)
		if missing.Check != nil || missing.Publish != nil || unmatched.Check != nil || unmatched.Publish != nil ||
			len(d.domains.Snapshot(nil)) != 0 || len(d.domainWake) != 0 || len(d.domainUrgent) != 0 {
			t.Fatal("unmatched reply was observed, checked, or published")
		}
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
				if (route.Check != nil) != tc.check || (route.Check != nil && route.Check()) || route.Publish != nil {
					t.Fatalf("unexpected answer route: check=%v publish=%v", route.Check != nil, route.Publish != nil)
				}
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
		if route.Check == nil || route.Check() || route.Publish == nil || len(d.domainUrgent) != 0 {
			t.Fatal("missing rule sets should deny admission and offer deferred publication")
		}
		live := d.Domains()
		if len(live.Records) != 1 {
			t.Fatalf("matched observation was not recorded: %+v", live)
		}
		r := live.Records[0]
		if r.Name != name || r.Source != "observed" || !r.ObservedAt.Equal(now) ||
			len(r.Addresses) != 1 || r.Addresses[0].IP != ip || !r.Addresses[0].ExpiresAt.Equal(now.Add(300*time.Second)) {
			t.Fatalf("observation did not retain the wire receipt and address: %+v", r)
		}
		var calls sync.WaitGroup
		for range 8 {
			calls.Go(route.Publish)
		}
		calls.Wait()
		if len(d.domainUrgent) != 1 {
			t.Fatal("first answer did not request publication")
		}
		<-d.domainUrgent
		route.Publish()
		if len(d.domainUrgent) != 0 {
			t.Fatal("same outstanding request queued another wake")
		}
		if !d.flushDomains() {
			t.Fatal("pending rule publication failed")
		}
		domainRefreshReplyCheckFile(t, d, `{"rules":[{"ip_cidr":["192.0.2.15/32"]}],"version":3}`)
		d.domainFirstQueued.Store(false) // Simulate the scheduler retiring its request.
		route.Publish()
		if len(d.domainUrgent) != 0 {
			t.Fatal("an already published revision queued a wake")
		}
		next := d.observeDomainReply(name+".", dnsAnswer(name+".", 300, "192.0.2.16"), now.Add(time.Second))
		if next.Publish == nil {
			t.Fatal("a new cacheable revision lost its publish callback")
		}
		next.Publish()
		if len(d.domainUrgent) != 1 {
			t.Fatal("an already published callback claimed the next revision's wake")
		}
	})
}
