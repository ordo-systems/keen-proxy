package daemon

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/stretchr/testify/require"
)

func TestDomainsObserveAndReconcile(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"example.com"}}}}
	cfg.Defaults()
	d.live.Store(cfg)
	d.cfg = cfg
	m := new(dns.Msg)
	rr, _ := dns.NewRR("www.example.com. 60 IN A 203.0.113.9")
	m.Answer = []dns.RR{rr}
	d.observeDomain("www.example.com.", m, time.Now())
	d.flushDomains()
	require.Len(t, d.Domains().Records, 1, "observation lost")
	oldSet := filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json")
	// A publish with the same DNS fingerprint must not overwrite live
	// answers with the empty sets used to compile the engine configuration.
	_, err := d.compileLocked(nil)
	require.NoError(t, err)
	raw, err := os.ReadFile(oldSet)
	require.NoError(t, err)
	require.Contains(t, string(raw), "203.0.113.9")
	notes := filepath.Join(d.opt.RuleSetDir, "dns-backup.json")
	require.NoError(t, os.WriteFile(notes, []byte("operator notes"), 0o600))
	changed := &model.Config{Groups: []model.Group{{Name: "other", Target: "direct", Entries: []string{"other.test"}}}}
	d.live.Store(changed)
	d.cfg = changed
	require.True(t, d.flushDomains(), "could not publish updated DNS rule sets")
	_, err = os.Stat(oldSet)
	require.ErrorIs(t, err, os.ErrNotExist, "superseded DNS rule set was not removed")
	_, err = os.Stat(notes)
	require.NoError(t, err, "unrelated DNS file was not preserved")
	require.Empty(t, d.Domains().Records, "old group observations exposed")
	_, err = d.RefreshDomains(context.Background(), []string{"example.com"}, false)
	require.Error(t, err, "refresh of removed domain accepted")
}

func TestLongObservedCNAMEPublishesAliasRuleSet(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "alias", Target: "direct", Entries: []string{"alias.test"}}}}
	d.cfg = cfg
	d.live.Store(cfg)
	const hops = 16
	owner := "alias.test."
	msg := new(dns.Msg)
	for i := range hops {
		target := fmt.Sprintf("hop%d.other.test.", i)
		msg.Answer = append(msg.Answer, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: owner, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 30},
			Target: target,
		})
		owner = target
	}
	msg.Answer = append(msg.Answer, dnsAnswer(owner, 60, "203.0.113.42").Answer...)
	d.observeDomain("alias.test.", msg, time.Now())
	d.flushDomains()

	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json"))
	require.NoError(t, err)
	require.Contains(t, string(raw), "203.0.113.42/32", "alias rule set did not receive the terminal IPv4")
}

func TestDomainPreviewDoesNotPopulateActiveCache(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{}
	cfg.Defaults()
	cfg.DNS.Upstreams = []string{"udp://127.0.0.1:1"}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := d.RefreshDomains(ctx, []string{"draft.test"}, true)
	require.Error(t, err, "cancellation ignored")
	require.Empty(t, d.Domains().Records, "preview escaped into active cache")
}

func TestDomainRefreshDue(t *testing.T) {
	now := time.Unix(1000, 0)
	for _, tc := range []struct {
		name string
		r    domaincache.ScheduleEntry
		want bool
	}{
		{"recent error with live addresses", domaincache.ScheduleEntry{Error: "DNS failure", HadAddresses: true, RenewAt: now.Add(time.Minute), AttemptedAt: now.Add(-29 * time.Second)}, false},
		{"error retry at floor with live addresses", domaincache.ScheduleEntry{Error: "DNS failure", HadAddresses: true, RenewAt: now.Add(time.Minute), AttemptedAt: now.Add(-30 * time.Second)}, true},
		{"recent empty answer", domaincache.ScheduleEntry{AttemptedAt: now.Add(-29 * time.Second)}, false},
		{"empty answer at floor", domaincache.ScheduleEntry{AttemptedAt: now.Add(-30 * time.Second)}, true},
		{"known positive before renewal", domaincache.ScheduleEntry{HadAddresses: true, RenewAt: now.Add(5 * time.Second)}, false},
		{"known positive at renewal", domaincache.ScheduleEntry{HadAddresses: true, RenewAt: now}, true},
		{"positive without renewal metadata", domaincache.ScheduleEntry{HadAddresses: true}, true},
		{"never attempted", domaincache.ScheduleEntry{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, domainRefreshDue(tc.r, now), "due")
		})
	}
}

func TestDomainRefreshQueueOrdersByDeadlineAndReservesRetry(t *testing.T) {
	now := time.Unix(1000, 0)
	existing := map[string]domaincache.ScheduleEntry{
		"short.test":       {HadAddresses: true, RenewAt: now, AnswerExpiresAt: now.Add(500 * time.Millisecond)},
		"earlier.test":     {HadAddresses: true, RenewAt: now.Add(-time.Second), AnswerExpiresAt: now.Add(4 * time.Second)},
		"long.test":        {HadAddresses: true, RenewAt: now.Add(time.Minute)},
		"error.test":       {Error: "DNS: SERVFAIL", HadAddresses: true, RenewAt: now.Add(time.Minute), AttemptedAt: now.Add(-31 * time.Second)},
		"empty.test":       {HadAddresses: false, AttemptedAt: now.Add(-31 * time.Second)},
		"fresh-empty.test": {HadAddresses: false, AttemptedAt: now.Add(-10 * time.Second)},
		"never.test":       {},
	}
	names := []string{"short.test", "earlier.test", "long.test", "error.test", "empty.test", "fresh-empty.test", "never.test"}
	queue := domainRefreshQueue(names, existing, nil, now)
	want := []string{"short.test", "earlier.test", "empty.test", "error.test", "never.test"}
	require.Equal(t, want, queue, "queue")
	// Two free slots filled by live records still leave one for a due retry.
	picked := pickDomainRefreshes(queue, existing, 2, false)
	require.Equal(t, []string{"short.test", "empty.test"}, picked, "picked")
	// A retry already inside the wave is not displaced.
	picked = pickDomainRefreshes(queue, existing, 3, false)
	require.Equal(t, []string{"short.test", "earlier.test", "empty.test"}, picked, "picked")
	// When one slot frees up, a retry already in flight satisfies the reservation.
	require.Equal(t, []string{"short.test"}, pickDomainRefreshes(queue, existing, 1, true), "want the shortest remaining TTL")
}

func TestShortDomainTTLRefreshesBeforeExpiry(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer socket.Close()
	addr, err := dns.NewRR("cdn.test. 4 IN A 203.0.113.9")
	require.NoError(t, err)
	alias, err := dns.NewRR("short.test. 60 IN CNAME cdn.test.")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg).SetReply(req)
		if req.Question[0].Name == "short.test." {
			resp.Answer = []dns.RR{alias, addr}
		}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()

	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"short.test", "empty.test"}}}}
	cfg.DNS.Upstreams = []string{"udp://" + socket.LocalAddr().String()}
	d.live.Store(cfg)
	d.cfg = cfg
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	initial, err := d.RefreshDomains(ctx, []string{"short.test", "empty.test"}, false)
	require.NoError(t, err, "initial DNS records: %+v", initial.Records)
	require.Len(t, initial.Records, 2, "initial DNS records: %+v", initial.Records)
	require.Empty(t, initial.Records[0].Addresses, "initial DNS records: %+v", initial.Records)
	require.Len(t, initial.Records[1].Addresses, 1, "initial DNS records: %+v", initial.Records)
	before := initial.Records[1].Addresses[0].ExpiresAt
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	go d.runDomains(ctx)
	for {
		select {
		case <-ctx.Done():
			require.FailNow(t, "four-second DNS answer was not refreshed before it expired")
		case <-ticker.C:
			records := d.Domains().Records
			require.True(t, records[0].AttemptedAt.Equal(initial.Records[0].AttemptedAt), "empty answer retried before the retry interval")
			require.NotEmpty(t, records[1].Addresses, "four-second DNS answer was not refreshed before it expired")
			require.True(t, time.Now().Before(before), "four-second DNS answer was not refreshed before it expired")
			if records[1].Addresses[0].ExpiresAt.After(before) {
				return
			}
		}
	}
}

func TestDomainSchedulerRefreshesDueNameDuringSlowQuery(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer socket.Close()
	var slowQueries, fastQueries atomic.Int32
	release := make(chan struct{})
	server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		name := req.Question[0].Name
		ttl := uint32(60)
		if name == "slow.test." {
			slowQueries.Add(1)
			select {
			case <-time.After(3 * time.Second):
			case <-release:
			}
		} else {
			fastQueries.Add(1)
			ttl = 4
		}
		resp := new(dns.Msg).SetReply(req)
		rr, _ := dns.NewRR(fmt.Sprintf("%s %d IN A 203.0.113.9", name, ttl))
		resp.Answer = []dns.RR{rr}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()
	defer close(release)

	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"slow.test", "fast.test"}}}}
	cfg.DNS.Upstreams = []string{"udp://" + socket.LocalAddr().String()}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	seed := func(name string, ttl uint32) {
		m := new(dns.Msg)
		rr, _ := dns.NewRR(fmt.Sprintf("%s %d IN A 203.0.113.9", name, ttl))
		m.Answer = []dns.RR{rr}
		d.domains.Observe(name, m, "observed")
	}
	start := time.Now()
	seed("slow.test", 2) // due after one second, answer takes longer
	seed("fast.test", 4) // due two seconds later, answer is immediate
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	go d.runDomains(ctx)

	deadline := start.Add(4 * time.Second)
	for {
		refreshed := false
		for _, r := range d.Domains().Records {
			if r.Name == "fast.test" && r.AttemptedAt.After(start.Add(500*time.Millisecond)) {
				refreshed = true
			}
		}
		if refreshed {
			break
		}
		require.True(t, time.Now().Before(deadline), "due name was not refreshed while the slow query was still running")
		time.Sleep(20 * time.Millisecond)
	}
	require.Equal(t, int32(1), slowQueries.Load(), "queries: slow=%d fast=%d, want one each", slowQueries.Load(), fastQueries.Load())
	require.Equal(t, int32(1), fastQueries.Load(), "queries: slow=%d fast=%d, want one each", slowQueries.Load(), fastQueries.Load())
}

func TestDomainSchedulerRefreshesOneSecondTTLBetweenScans(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer socket.Close()
	server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg).SetReply(req)
		rr, _ := dns.NewRR("short.test. 1 IN A 203.0.113.9")
		resp.Answer = []dns.RR{rr}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()

	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"short.test"}}}}
	cfg.DNS.Upstreams = []string{"udp://" + socket.LocalAddr().String()}
	cfg.DNS.Fallback = ""
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	// Install the configuration and deliver the answer between periodic scans.
	time.Sleep(700 * time.Millisecond)
	d.mu.Lock()
	d.cfg = cfg
	d.live.Store(cfg)
	d.mu.Unlock()
	m := new(dns.Msg)
	rr, _ := dns.NewRR("short.test. 1 IN A 203.0.113.9")
	m.Answer = []dns.RR{rr}
	observed := time.Now()
	d.observeDomain("short.test.", m, time.Now())
	baseline := observed
	for _, r := range d.Domains().Records {
		if r.Name == "short.test" {
			baseline = r.AttemptedAt
		}
	}
	deadline := observed.Add(time.Second)
	for {
		refreshed := false
		for _, r := range d.Domains().Records {
			if r.Name == "short.test" && r.AttemptedAt.After(baseline) {
				refreshed = true
			}
		}
		if refreshed {
			require.True(t, time.Now().Before(deadline), "one-second answer was only renewed after it expired")
			return
		}
		require.True(t, time.Now().Before(deadline), "one-second answer was not renewed before it expired")
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRefreshStopsUnusedObservedNames(t *testing.T) {
	now := time.Now()
	cfg := &model.Config{Groups: []model.Group{{Entries: []string{"example.com"}}}}
	records := []domaincache.Record{{Name: "old.example.com", ObservedAt: now.Add(-11 * time.Minute)}, {Name: "new.example.com", ObservedAt: now.Add(-time.Minute)}}
	names := refreshDomainNames(cfg, records, now)
	require.NotContains(t, names, "old.example.com")
	require.Contains(t, names, "new.example.com")
	require.Contains(t, names, "example.com")
}
func TestSameDomainDifferentGroupsIsConflict(t *testing.T) {
	cfg := &model.Config{Groups: []model.Group{{Name: "one", Target: "direct", Entries: []string{"example.com"}}, {Name: "two", Target: "vpn", Entries: []string{"example.com"}}}}
	records := []domaincache.Record{{Name: "example.com", Addresses: []domaincache.Address{{IP: "203.0.113.1"}}}}
	require.Len(t, domainConflicts(cfg, records)["203.0.113.1"], 2, "same name hides group ambiguity")
	note := dnsRouteNote(cfg, records, compile.DomainTag(cfg.Groups[0]), "203.0.113.1")
	require.Contains(t, note, "example.com")
	require.Contains(t, note, "ambiguous")
	cfg.Groups[1].Target = model.TargetBlock
	require.Empty(t, domainConflicts(cfg, records), "block group caused a DNS IP conflict")
	cfg.Groups[1].Target = "vpn"
	cfg.OpenWrtScope = &model.OpenWrtScope{Group: "two"}
	require.Empty(t, domainConflicts(cfg, records), "scoped group caused an ordinary DNS conflict")
	note = dnsRouteNote(cfg, records, compile.DomainTag(cfg.Groups[0]), "203.0.113.1")
	require.Contains(t, note, "example.com")
	require.NotContains(t, note, "ambiguous")
}

func TestDomainResolutionInFlightCancellation(t *testing.T) {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer socket.Close()
	received := make(chan struct{}, 4)
	go func() {
		buf := make([]byte, 1024)
		for {
			if _, _, err := socket.ReadFrom(buf); err != nil {
				return
			}
			received <- struct{}{}
		}
	}()
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{}
	cfg.Defaults()
	cfg.DNS.Upstreams = []string{"udp://" + socket.LocalAddr().String()}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := d.RefreshDomains(ctx, []string{"one.test", "two.test", "three.test", "four.test"}, true)
		done <- err
	}()
	select {
	case <-received:
	case <-time.After(time.Second):
		require.FailNow(t, "no DNS request")
	}
	cancel()
	select {
	case err := <-done:
		require.Error(t, err, "canceled resolution succeeded")
	case <-time.After(time.Second):
		require.FailNow(t, "in-flight DNS did not cancel")
	}
	require.Empty(t, d.domainSlots, "resolution slots leaked")
}

func TestCommitDomainStartsTTLAtReceipt(t *testing.T) {
	var clock atomic.Int64
	now := func() time.Time { return time.Unix(0, clock.Load()) }
	base := time.Unix(1000, 0)
	cache := domaincache.New(now)
	d := New(Options{RuleSetDir: t.TempDir()})
	d.resetDomainGeneration()
	g := d.domainGeneration.Load()
	defer g.cancel()
	answer := func(ttl uint32) *dns.Msg {
		rr, _ := dns.NewRR(fmt.Sprintf("slow.test. %d IN A 203.0.113.9", ttl))
		m := new(dns.Msg)
		m.Answer = []dns.RR{rr}
		return m
	}
	for _, tc := range []struct {
		name    string
		ttl     uint32
		elapsed time.Duration
		live    bool
	}{
		{"reply expired behind the lock", 1, 2 * time.Second, false},
		{"reply still live behind the lock", 30, 2 * time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock.Store(base.UnixNano())
			received := now()
			d.mu.Lock()
			done := make(chan struct{})
			go func() {
				d.commitDomain(g, cache, "slow.test", answer(tc.ttl), "", received)
				close(done)
			}()
			clock.Store(base.Add(tc.elapsed).UnixNano())
			d.mu.Unlock()
			<-done
			records := cache.Snapshot([]string{"slow.test"})
			require.Len(t, records, 1, "want one attempt")
			r := records[0]
			require.Equal(t, time.Duration(tc.ttl)*time.Second, r.AnswerExpiresAt.Sub(received), "answer expiry from the wire")
			if !tc.live {
				require.Empty(t, r.Addresses, "published addresses after the reply expired behind the lock")
				return
			}
			require.Len(t, r.Addresses, 1, "addresses = %+v", r.Addresses)
			require.Equal(t, time.Duration(tc.ttl)*time.Second, r.Addresses[0].ExpiresAt.Sub(received), "addresses = %+v, want receipt-based expiry", r.Addresses)
		})
	}
}

func TestPickSaturatedRefreshes(t *testing.T) {
	existing := map[string]domaincache.ScheduleEntry{"kept.test": {HadAddresses: true, RenewAt: time.Unix(999, 0)}}
	due := []string{"kept.test", "new.test", "other.test"}
	for _, tc := range []struct {
		name      string
		free      int
		probeDue  bool
		want      []string
		wantProbe bool
	}{
		{"retained renewal keeps the last slot", 1, false, []string{"kept.test"}, false},
		{"retained renewal beats a due probe", 1, true, []string{"kept.test"}, false},
		{"freed slot admits one unknown", 2, true, []string{"kept.test", "new.test"}, true},
		{"unknowns stay out while the probe is gated", 2, false, []string{"kept.test"}, false},
		{"only one unknown per probe", 4, true, []string{"kept.test", "new.test"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			picked, probed := pickSaturatedRefreshes(due, existing, tc.free, false, tc.probeDue)
			require.Equal(t, tc.want, picked, "picked")
			require.Equal(t, tc.wantProbe, probed, "probed")
		})
	}
}

func TestDomainSchedulerPacesAdmissionWhenCacheFull(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer socket.Close()
	var probeQueries, renewalQueries atomic.Int32
	server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		name := domaincache.Normalize(req.Question[0].Name)
		if name == "zzz-probe.test" {
			probeQueries.Add(1)
		} else {
			renewalQueries.Add(1)
		}
		resp := new(dns.Msg).SetReply(req)
		rr, _ := dns.NewRR(name + ". 300 IN A 203.0.113.9")
		resp.Answer = []dns.RR{rr}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()

	// More configured names than the cache retains, all answered with a
	// healthy TTL by a fast local resolver.
	names := make([]string, 0, domaincache.MaxRecords+1)
	for i := 0; i < domaincache.MaxRecords; i++ {
		names = append(names, fmt.Sprintf("n%04d.example.test", i))
	}
	names = append(names, "zzz-probe.test")
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: names}}}
	cfg.DNS.Upstreams = []string{"udp://" + socket.LocalAddr().String()}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	// This test covers scheduler admission, so rule-set writes stay disabled;
	// rebuilding 4097 entries against 4096 records would only dominate it.
	answer := func(name string, ttl uint32) *dns.Msg {
		rr, _ := dns.NewRR(fmt.Sprintf("%s. %d IN A 203.0.113.9", name, ttl))
		m := new(dns.Msg)
		m.Answer = []dns.RR{rr}
		return m
	}
	for _, name := range names[:domaincache.MaxRecords] {
		d.domains.Observe(name, answer(name, 300), "resolved")
	}
	// A retained short-TTL name must keep renewing even while admission of
	// unknown names is paced.
	d.domains.Observe(names[0], answer(names[0], 1), "resolved")
	require.Equal(t, domaincache.MaxRecords, d.domains.Size(), "seeded cache size")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	go d.runDomains(ctx)
	deadline := start.Add(3 * time.Second)
	for time.Now().Before(deadline) && (probeQueries.Load() == 0 || renewalQueries.Load() == 0) {
		time.Sleep(10 * time.Millisecond)
	}
	require.Equal(t, int32(1), probeQueries.Load(), "saturated cache probed unknown names, want exactly one")
	require.NotZero(t, renewalQueries.Load(), "retained short-TTL name was not renewed while the cache was full")
	// Completing the probe must not start an evict/resolve loop for the
	// configured names that do not fit in the cache.
	time.Sleep(300 * time.Millisecond)
	require.Equal(t, int32(1), probeQueries.Load(), "saturated cache probed unknown names, want one")
	require.LessOrEqual(t, renewalQueries.Load(), int32(1), "retained name renewed more than once")
	require.Equal(t, domaincache.MaxRecords, d.domains.Size(), "cache size after paced admission")

	// The cached children still match the new suffix but were never observed:
	// only the two explicitly configured names should compete for renewals.
	newNames := []string{"example.test", "other.test"}
	newCfg := &model.Config{Groups: []model.Group{{Name: "new", Target: "direct", Entries: newNames}}}
	newCfg.DNS = cfg.DNS
	d.mu.Lock()
	d.live.Store(newCfg)
	d.resetDomainGeneration()
	d.mu.Unlock()
	d.wakeDomains()
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		if records := d.domains.Snapshot(newNames); len(records) == 2 &&
			len(records[0].Addresses) == 1 && len(records[1].Addresses) == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	require.FailNowf(t, "new configuration did not warm both names", "%+v", d.domains.Snapshot(newNames))
}

// dnsAnswer builds a successful A answer for name with one address.
func dnsAnswer(name string, ttl uint32, ip string) *dns.Msg {
	rr, _ := dns.NewRR(fmt.Sprintf("%s %d IN A %s", name, ttl, ip))
	m := new(dns.Msg)
	m.Answer = []dns.RR{rr}
	return m
}

// waitRuleSetIP waits until the written rule set contains ip.
func waitRuleSetIP(t *testing.T, path, ip string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil && strings.Contains(string(raw), ip) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	raw, err := os.ReadFile(path)
	require.FailNowf(t, "rule set did not contain IP in time", "rule set %s did not contain %s within %v (read %q: %v)", path, ip, within, raw, err)
}

// A changed one-second device answer must reach the written rule set well
// before the one-second periodic cadence; refreshing the cache is not enough.
func TestShortTTLDeviceAnswerPublishesRuleSetBeforePeriodicFlush(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"short.test"}}}}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	d.observeDomain("short.test.", dnsAnswer("short.test.", 300, "203.0.113.1"), time.Now())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	path := filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json")
	waitRuleSetIP(t, path, "203.0.113.1", 2*time.Second)
	// This answer lands just after a rebuild, so the old periodic gate would
	// wait nearly a full second before publishing it.
	d.observeDomain("short.test.", dnsAnswer("short.test.", 1, "203.0.113.10"), time.Now())
	waitRuleSetIP(t, path, "203.0.113.10", 800*time.Millisecond)

	// A long service reply is already cached but has not reached the file.
	// Observing the same IP with a short TTL must advance that pending write.
	d.commitDomain(d.domainGeneration.Load(), d.domains, "short.test", dnsAnswer("short.test.", 300, "203.0.113.30"), "", time.Now())
	d.observeDomain("short.test.", dnsAnswer("short.test.", 1, "203.0.113.30"), time.Now())
	waitRuleSetIP(t, path, "203.0.113.30", 800*time.Millisecond)
}

func TestShortTTLAnswerPublishesAddressPromotedByAnotherSnapshot(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"short.test"}}}}
	d.live.Store(cfg)
	d.cfg = cfg
	start := time.Now()
	var clock atomic.Int64
	clock.Store(start.UnixNano())
	d.domains = domaincache.New(func() time.Time { return time.Unix(0, clock.Load()) })
	full := new(dns.Msg)
	for i := 1; i <= 32; i++ {
		full.Answer = append(full.Answer, dnsAnswer("short.test.", 4, fmt.Sprintf("198.51.100.%d", i)).Answer[0])
	}
	d.domains.ObserveAt("short.test", full, "observed", start)
	d.domains.ObserveAt("short.test", dnsAnswer("short.test.", 30, "203.0.113.50"), "observed", start.Add(time.Second))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	path := filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json")
	waitRuleSetIP(t, path, "198.51.100.1", 2*time.Second)

	now := start.Add(4 * time.Second)
	clock.Store(now.UnixNano())
	// A status read may promote the reserve before the short reply reaches
	// ObserveAt. This must not look like an already-published IP.
	records := d.domains.Snapshot(nil)
	require.Len(t, records, 1, "status snapshot did not promote the reserved IP: %+v", records)
	require.Len(t, records[0].Addresses, 1, "status snapshot did not promote the reserved IP: %+v", records)
	require.Equal(t, "203.0.113.50", records[0].Addresses[0].IP, "status snapshot did not promote the reserved IP: %+v", records)
	d.observeDomain("short.test.", dnsAnswer("short.test.", 1, "203.0.113.50"), now)
	waitRuleSetIP(t, path, "203.0.113.50", 800*time.Millisecond)
}

// A background refresh that changes a short-TTL routing union must publish
// without waiting for the periodic flush.
func TestResolvedShortTTLAnswerPublishesRuleSetBeforePeriodicFlush(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"short.test"}}}}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	d.domains.ObserveAt("short.test", dnsAnswer("short.test.", 300, "203.0.113.1"), "resolved", time.Now())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	path := filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json")
	waitRuleSetIP(t, path, "203.0.113.1", 2*time.Second)
	gen := d.domainGeneration.Load()
	require.NotNil(t, gen, "missing domain generation")
	d.commitDomain(gen, d.domains, "short.test", dnsAnswer("short.test.", 1, "203.0.113.20"), "", time.Now())
	waitRuleSetIP(t, path, "203.0.113.20", 800*time.Millisecond)
}

func TestAppliedRefreshPublishesShortTTLBeforeBatchCompletes(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer socket.Close()
	release := make(chan struct{})
	server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		name := req.Question[0].Name
		if name == "slow.test." {
			<-release
		}
		resp := new(dns.Msg).SetReply(req)
		resp.Answer = dnsAnswer(name, 1, "203.0.113.40").Answer
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()
	defer close(release)

	d := New(Options{RuleSetDir: t.TempDir()})
	names := []string{"short.test", "slow.test"}
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: names}}}
	cfg.DNS.Upstreams = []string{"udp://" + socket.LocalAddr().String()}
	d.live.Store(cfg)
	d.cfg = cfg
	for _, name := range names {
		d.domains.Observe(name, dnsAnswer(name+".", 300, "203.0.113.1"), "resolved")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	path := filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json")
	waitRuleSetIP(t, path, "203.0.113.1", 2*time.Second)
	done := make(chan error, 1)
	go func() {
		_, err := d.RefreshDomains(ctx, names, false)
		done <- err
	}()
	waitRuleSetIP(t, path, "203.0.113.40", 800*time.Millisecond)
	select {
	case err := <-done:
		require.FailNowf(t, "refresh batch ended before the slow reply was released", "%v", err)
	default:
	}
}

// A cache full of records from an old configuration must not throttle the
// replacement list: inactive records are reclaimed before admission is paced.
func TestDomainSchedulerReclaimsInactiveCacheAtCapacity(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer socket.Close()
	var queries atomic.Int32
	server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		queries.Add(1)
		resp := new(dns.Msg).SetReply(req)
		rr, _ := dns.NewRR(req.Question[0].Name + " 300 IN A 203.0.113.9")
		resp.Answer = []dns.RR{rr}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()

	names := make([]string, 0, domaincache.MaxRecords+1)
	for i := range domaincache.MaxRecords {
		names = append(names, fmt.Sprintf("n%04d.new.test", i))
	}
	names = append(names, "zzz-new.test")
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: names}}}
	cfg.DNS.Upstreams = []string{"udp://" + socket.LocalAddr().String()}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	for i := range domaincache.MaxRecords {
		name := fmt.Sprintf("old%04d.stale.test", i)
		d.domains.Observe(name, dnsAnswer(name+".", 300, "203.0.113.1"), "resolved")
	}
	require.Equal(t, domaincache.MaxRecords, d.domains.Size(), "seeded cache size")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && queries.Load() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	// The old saturated path admitted exactly one probe per 30 seconds while
	// stale records held every slot.
	require.GreaterOrEqual(t, queries.Load(), int32(2), "scheduler admitted replacement names immediately, want at least two")
}

// Retention must decide eligibility from live records: a matching child
// observed after the scheduler snapshot stays, while old or unrelated names go.
func TestRetainScheduledKeepsRecentlyObservedChildren(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"parent.test"}}}}
	d.live.Store(cfg)
	d.cfg = cfg
	now := time.Now()
	d.domains.ObserveAt("child.parent.test", dnsAnswer("child.parent.test.", 60, "203.0.113.3"), "observed", now)
	d.domains.ObserveAt("old.parent.test", dnsAnswer("old.parent.test.", 60, "203.0.113.4"), "observed", now.Add(-11*time.Minute))
	d.domains.ObserveAt("live.parent.test", dnsAnswer("live.parent.test.", 3600, "203.0.113.6"), "observed", now.Add(-11*time.Minute))
	d.domains.ObserveAt("stale.test", dnsAnswer("stale.test.", 60, "203.0.113.5"), "resolved", now)
	gen := d.domainGeneration.Load()
	require.NotNil(t, gen, "missing domain generation")
	require.True(t, d.retainScheduled(gen, d.domainIndexFor(cfg)), "retention skipped for the current generation")
	var names []string
	for _, r := range d.domains.Snapshot(nil) {
		names = append(names, r.Name)
	}
	require.Equal(t, []string{"child.parent.test", "live.parent.test"}, names, "retained names")
}

// A device reply received before a newer resolved answer must keep that
// answer's routable address even when the device reply commits later.
func TestOlderObservedEmptyAnswerKeepsNewerResolvedAddress(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"race.test"}}}}
	d.live.Store(cfg)
	d.cfg = cfg
	newer := time.Now().Add(-time.Second)
	older := newer.Add(-time.Second)
	gen := d.domainGeneration.Load()
	require.NotNil(t, gen, "missing domain generation")
	d.commitDomain(gen, d.domains, "race.test", dnsAnswer("race.test.", 30, "203.0.113.9"), "", newer)
	d.observeDomain("race.test.", new(dns.Msg), older)
	records := d.domains.Snapshot([]string{"race.test"})
	require.Len(t, records, 1, "older empty device reply replaced the newer resolved answer: %+v", records)
	require.Len(t, records[0].Addresses, 1, "older empty device reply replaced the newer resolved answer: %+v", records)
	require.Equal(t, "203.0.113.9", records[0].Addresses[0].IP, "older empty device reply replaced the newer resolved answer: %+v", records)
	require.True(t, records[0].HadAddresses, "older empty reply cleared the successful-answer state")
	require.True(t, records[0].CheckedAt.Equal(newer), "commit time = %v, want the newer receipt %v", records[0].CheckedAt, newer)
}

// A reserve address must reach the real rule file when an expiring visible
// address frees its slot, without another DNS answer or a status read. All
// resolver slots stay busy, so the write cannot ride on a query completion.
func TestReservedAddressPublishedWhenSlotOpens(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"short.test"}}}}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	for range cap(d.domainSlots) {
		d.domainSlots <- struct{}{}
	}
	defer func() {
		for range cap(d.domainSlots) {
			<-d.domainSlots
		}
	}()
	start := time.Now()
	full := new(dns.Msg)
	for i := 1; i <= 32; i++ {
		full.Answer = append(full.Answer, dnsAnswer("short.test.", 5, fmt.Sprintf("198.51.100.%d", i)).Answer[0])
	}
	d.domains.ObserveAt("short.test", full, "observed", start.Add(-4500*time.Millisecond))
	reserveAt := start.Add(-2500 * time.Millisecond)
	d.domains.ObserveAt("short.test", dnsAnswer("short.test.", 4, "203.0.113.77"), "observed", reserveAt)
	reserveExpiry := reserveAt.Add(4 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	path := filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json")
	waitRuleSetIP(t, path, "198.51.100.1", 2*time.Second)
	waitRuleSetIP(t, path, "203.0.113.77", time.Until(reserveExpiry))
	require.True(t, time.Now().Before(reserveExpiry), "reserve address was published only after it expired")
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil && !strings.Contains(string(raw), "203.0.113.77") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	require.FailNow(t, "expired reserve address stayed in the rule set")
}

// A long original TTL that route journaling left with under a second of life
// must still wake the scheduler; its reserve address has to be written at the
// slot opening before it expires, long before the next periodic scan.
func TestDelayedLongTTLReserveWakesPublication(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"short.test"}}}}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	time.Sleep(20 * time.Millisecond)
	now := time.Now()
	full := new(dns.Msg)
	for i := 1; i <= 32; i++ {
		full.Answer = append(full.Answer, dnsAnswer("short.test.", 5, fmt.Sprintf("198.51.100.%d", i)).Answer[0])
	}
	d.domains.ObserveAt("short.test", full, "observed", now.Add(-4500*time.Millisecond))
	// The upstream TTL is long, but the delayed delivery leaves 0.9 seconds.
	reserveAt := now.Add(-299100 * time.Millisecond)
	expiry := reserveAt.Add(300 * time.Second)
	d.observeDomain("short.test.", dnsAnswer("short.test.", 300, "203.0.113.79"), reserveAt)
	path := filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json")
	waitRuleSetIP(t, path, "203.0.113.79", time.Until(expiry))
	require.True(t, time.Now().Before(expiry), "delayed reserve address was published after it expired")
}

// With one reclaimed name slot and several missing roots, only one background
// query may leave. The matching child with a live client address, last observed
// eleven minutes ago, must survive retention, admission and the commit.
func TestBackgroundAdmissionFillsOneFreedSlot(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	var queries atomic.Int32
	started := make(chan struct{}, 16)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		queries.Add(1)
		started <- struct{}{}
		<-release
		resp := new(dns.Msg).SetReply(req)
		rr, _ := dns.NewRR(req.Question[0].Name + " 300 IN A 203.0.113.9")
		resp.Answer = []dns.RR{rr}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	defer func() {
		releaseAll()
		_ = server.Shutdown()
	}()

	names := make([]string, 0, 4097)
	for i := range 4094 {
		names = append(names, fmt.Sprintf("r%04d.test", i))
	}
	names = append(names, "parent.test", "missing0.test", "missing1.test")
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: names}}}
	cfg.DNS.Upstreams = []string{"udp://" + socket.LocalAddr().String()}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	now := time.Now()
	for i := range 4094 {
		name := fmt.Sprintf("r%04d.test", i)
		d.domains.ObserveAt(name, dnsAnswer(name+".", 300, "203.0.113.1"), "resolved", now)
	}
	d.domains.ObserveAt("stale.test", dnsAnswer("stale.test.", 300, "203.0.113.2"), "resolved", now)
	d.domains.ObserveAt("child.parent.test", dnsAnswer("child.parent.test.", 3600, "203.0.113.77"), "observed", now.Add(-11*time.Minute))
	require.Equal(t, domaincache.MaxRecords, d.domains.Size(), "seeded cache size")
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		require.FailNow(t, "scheduler did not dispatch the reclaimed slot")
	}
	require.Equal(t, int32(1), queries.Load(), "scheduler dispatched names for one freed slot")
	for range 3 {
		d.wakeDomains()
		time.Sleep(30 * time.Millisecond)
	}
	require.Equal(t, int32(1), queries.Load(), "waking the scheduler dispatched additional probes")
	releaseAll()
	admitted := ""
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		for _, name := range []string{"missing0.test", "missing1.test", "parent.test"} {
			if records := d.domains.Snapshot([]string{name}); len(records) == 1 && len(records[0].Addresses) == 1 {
				admitted = name
			}
		}
		if admitted != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	require.NotEmpty(t, admitted, "the admitted query never committed")
	require.Equal(t, domaincache.MaxRecords, d.domains.Size(), "cache size after commit")
	child := d.domains.Snapshot([]string{"child.parent.test"})
	require.Len(t, child, 1, "protected child route did not survive admission: %+v", child)
	require.Len(t, child[0].Addresses, 1, "protected child route did not survive admission: %+v", child)
	require.Equal(t, "203.0.113.77", child[0].Addresses[0].IP, "protected child route did not survive admission: %+v", child)
	require.Empty(t, d.domains.Snapshot([]string{"stale.test"}), "stale record survived retention")
	d.flushDomains()
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json"))
	require.NoError(t, err)
	require.Contains(t, string(raw), "203.0.113.77", "protected child route missing from the rule set")
}

// A failed opening write must not confirm the projection. The startup write
// succeeds first; the directory is broken only for the opening write, and the
// reserve expires before the next ordinary flush. Only the 100 ms retry floor
// can publish it in time.
func TestReservePublicationRetriesAfterWriteError(t *testing.T) {
	dir := t.TempDir()
	d := New(Options{RuleSetDir: dir})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"short.test"}}}}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	for range cap(d.domainSlots) {
		d.domainSlots <- struct{}{}
	}
	defer func() {
		for range cap(d.domainSlots) {
			<-d.domainSlots
		}
	}()
	start := time.Now()
	full := new(dns.Msg)
	for i := 1; i <= 32; i++ {
		full.Answer = append(full.Answer, dnsAnswer("short.test.", 5, fmt.Sprintf("198.51.100.%d", i)).Answer[0])
	}
	d.domains.ObserveAt("short.test", full, "observed", start.Add(-4500*time.Millisecond))
	// The reserve is live when the published addresses expire at +500 ms and
	// gone before the next ordinary flush at about +1 s.
	d.domains.ObserveAt("short.test", dnsAnswer("short.test.", 1, "203.0.113.78"), "observed", start.Add(-100*time.Millisecond))
	reserveExpiry := start.Add(900 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	path := filepath.Join(dir, compile.DomainTag(cfg.Groups[0])+".json")
	// Let the startup write succeed before breaking the directory, so the
	// reported error can only belong to the opening write.
	waitRuleSetIP(t, path, "198.51.100.1", 400*time.Millisecond)
	require.NoError(t, os.RemoveAll(dir))
	require.NoError(t, os.WriteFile(dir, []byte("not a directory"), 0o600))
	deadline := start.Add(950 * time.Millisecond)
	for {
		d.domainMu.Lock()
		failed := d.domainError
		d.domainMu.Unlock()
		if failed != "" {
			break
		}
		require.False(t, time.Now().After(deadline), "opening write failure was not reported")
		time.Sleep(5 * time.Millisecond)
	}
	// Repair only after the opening write has failed. The retry is paced by the
	// 100 ms floor and must land before the reserve expires.
	require.NoError(t, os.Remove(dir))
	require.NoError(t, os.Mkdir(dir, 0o700))
	waitRuleSetIP(t, path, "203.0.113.78", time.Until(reserveExpiry))
	require.True(t, time.Now().Before(reserveExpiry), "retry published the reserve only after it expired")
}

// A routine long-TTL completion must not rebuild the rule files ahead of the
// periodic cadence; only the cadence, an urgent short-TTL request, or an armed
// slot-opening deadline publishes.
func TestLongSuccessCompletionWaitsForPeriodicPublication(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"long.test"}}}}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	d.domains.Observe("long.test", dnsAnswer("long.test.", 300, "203.0.113.1"), "resolved")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	path := filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json")
	waitRuleSetIP(t, path, "203.0.113.1", 2*time.Second)
	res, ok := d.domains.Reserve("long.test", false)
	require.True(t, ok, "existing name reservation refused")
	gen := d.domainGeneration.Load()
	require.NotNil(t, gen, "missing domain generation")
	d.commitScheduledDomain(gen, res, dnsAnswer("long.test.", 300, "203.0.113.2"), "", time.Now())
	d.wakeDomains()
	time.Sleep(200 * time.Millisecond)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "203.0.113.2", "routine completion published before the periodic cadence")
	waitRuleSetIP(t, path, "203.0.113.2", 2*time.Second)
}

func TestLateManualDNSResult(t *testing.T) {
	const name = "generation.test"
	at := time.Unix(1000, 0)
	d := New(Options{RuleSetDir: t.TempDir()})
	d.domains = domaincache.New(func() time.Time { return at })
	old := d.domainGeneration.Load()
	d.resetDomainGeneration()
	current := d.domainGeneration.Load()
	defer current.cancel()

	reply := dnsAnswer(name+".", 60, "203.0.113.9")
	d.commitDomain(old, d.domains, name, reply, "", at)
	require.Empty(t, d.domains.Snapshot(nil), "manual reply from the replaced generation was stored")
	d.commitDomain(current, d.domains, name, reply, "", at)
	got := d.domains.Snapshot(nil)
	require.Len(t, got, 1, "manual reply from the current generation was not stored: %+v", got)
	require.Equal(t, name, got[0].Name, "manual reply from the current generation was not stored: %+v", got)
	require.Len(t, got[0].Addresses, 1, "manual reply from the current generation was not stored: %+v", got)
	require.Equal(t, "203.0.113.9", got[0].Addresses[0].IP, "manual reply from the current generation was not stored: %+v", got)
}

func TestAbortedDNSCanReserveAgain(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	gen := d.domainGeneration.Load()
	defer gen.cancel()

	const name = "cancel.test"
	res, ok := d.domains.Reserve(name, false)
	require.True(t, ok, "initial reservation refused")
	d.commitScheduledDomain(gen, res, nil, "", time.Time{})
	require.Empty(t, d.domains.Snapshot(nil), "canceled query stored a record")
	_, ok = d.domains.Reserve(name, false)
	require.True(t, ok, "canceled query blocked the next reservation")
}

func TestFailedScheduledProbeIsPaced(t *testing.T) {
	const name, failure = "retry.test", "DNS: SERVFAIL"
	at := time.Unix(1000, 0)
	d := New(Options{RuleSetDir: t.TempDir()})
	d.domains = domaincache.New(func() time.Time { return at })
	gen := d.domainGeneration.Load()
	defer gen.cancel()

	res, ok := d.domains.Reserve(name, false)
	require.True(t, ok, "initial reservation refused")
	d.commitScheduledDomain(gen, res, nil, failure, at)
	records := d.domains.Snapshot([]string{name})
	require.Len(t, records, 1, "scheduled DNS failure or attempt time was not stored: %+v", records)
	require.Equal(t, failure, records[0].Error, "scheduled DNS failure or attempt time was not stored: %+v", records)
	require.True(t, records[0].AttemptedAt.Equal(at), "scheduled DNS failure or attempt time was not stored: %+v", records)
	require.False(t, domainRefreshDue(records[0].ScheduleEntry(), at.Add(29*time.Second)), "failed probe became eligible before the 30-second retry floor")
	require.True(t, domainRefreshDue(records[0].ScheduleEntry(), at.Add(30*time.Second)), "failed probe was not eligible at the 30-second retry floor")
}

// A result from a replaced configuration generation must release its promise
// and leave the cache usable for the next generation.
func TestStaleGenerationCommitReleasesReservation(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"generation.test"}}}}
	d.live.Store(cfg)
	d.cfg = cfg
	old := d.domainGeneration.Load()
	require.NotNil(t, old, "missing domain generation")
	res, ok := d.domains.Reserve("generation.test", false)
	require.True(t, ok, "reservation missing")
	d.resetDomainGeneration()
	d.commitScheduledDomain(old, res, dnsAnswer("generation.test.", 60, "203.0.113.9"), "", time.Now())
	require.Zero(t, d.domains.Size(), "stale generation stored records")
	_, ok = d.domains.Reserve("generation.test", false)
	require.True(t, ok, "stale commit leaked the reservation")
}

// A publication deadline inside the coalescing pause bypasses it; a later
// deadline waits for the 100 ms floor.
func TestUrgentWriteAtBypassesCoalescingForShortWindow(t *testing.T) {
	t0 := time.Unix(1000, 0)
	now := t0.Add(10 * time.Millisecond)
	for _, tc := range []struct {
		name      string
		lastFlush time.Time
		deadline  time.Time
		want      time.Time
	}{
		{"deadline inside floor", t0, t0.Add(60 * time.Millisecond), now},
		{"deadline after floor", t0, t0.Add(500 * time.Millisecond), t0.Add(domainUrgentFlushInterval)},
		{"expired notification covers live requests", t0, t0.Add(-time.Second), now},
		{"no deadline", t0, time.Time{}, t0.Add(domainUrgentFlushInterval)},
		{"no previous flush", time.Time{}, t0.Add(5 * time.Second), now},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := urgentWriteAt(tc.lastFlush, tc.deadline, now)
			require.True(t, got.Equal(tc.want), "urgentWriteAt = %v, want %v", got, tc.want)
		})
	}
}

// A failed write paces every later attempt, including an expired notification.
func TestCapWriteAtRetryFloor(t *testing.T) {
	t0 := time.Unix(1000, 0)
	now := t0.Add(10 * time.Millisecond)
	retry := t0.Add(domainUrgentFlushInterval)
	for _, tc := range []struct {
		name    string
		at      time.Time
		retryAt time.Time
		want    time.Time
	}{
		{"attempt before retry floor", now, retry, retry},
		{"attempt after retry floor", retry.Add(time.Millisecond), retry, retry.Add(time.Millisecond)},
		{"no failed write", now, time.Time{}, now},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := capWriteAt(tc.at, tc.retryAt)
			require.True(t, got.Equal(tc.want), "capWriteAt = %v, want %v", got, tc.want)
		})
	}
}

// A fresher record with the same opening time but a shorter reserve window must
// replace the armed opening because its computed write is earlier.
func TestSelectOpeningRecomputesShorterWindow(t *testing.T) {
	t0 := time.Unix(1000, 0)
	now := t0.Add(10 * time.Millisecond)
	opening := t0.Add(40 * time.Millisecond)
	for _, tc := range []struct {
		name               string
		armedAt, armedTill time.Time
		freshAt, freshTill time.Time
		wantAt, wantTill   time.Time
	}{
		{"same opening shorter window", opening, t0.Add(5 * time.Second), opening, t0.Add(70 * time.Millisecond), opening, t0.Add(70 * time.Millisecond)},
		{"later fresh window", opening, t0.Add(5 * time.Second), opening.Add(160 * time.Millisecond), t0.Add(5 * time.Second), opening, t0.Add(5 * time.Second)},
		{"armed empty adopts fresh", time.Time{}, time.Time{}, opening, t0.Add(5 * time.Second), opening, t0.Add(5 * time.Second)},
		{"fresh empty keeps armed", opening, t0.Add(5 * time.Second), time.Time{}, time.Time{}, opening, t0.Add(5 * time.Second)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at, until := selectOpening(tc.armedAt, tc.armedTill, tc.freshAt, tc.freshTill, t0, now)
			require.True(t, at.Equal(tc.wantAt), "selectOpening = %v until %v, want %v until %v", at, until, tc.wantAt, tc.wantTill)
			require.True(t, until.Equal(tc.wantTill), "selectOpening = %v until %v, want %v until %v", at, until, tc.wantAt, tc.wantTill)
		})
	}
}

// Opening writes coalesce to the floor while the reserve survives it, but not
// past a shorter publication window.
func TestOpeningFlushCoalescesWhileReserveLives(t *testing.T) {
	t0 := time.Unix(1000, 0)
	now := t0.Add(10 * time.Millisecond)
	for _, tc := range []struct {
		name         string
		lastFlush    time.Time
		openingAt    time.Time
		openingUntil time.Time
		want         time.Time
	}{
		{"reserve outlives floor", t0, t0.Add(20 * time.Millisecond), t0.Add(5 * time.Second), t0.Add(domainUrgentFlushInterval)},
		{"window shorter than floor", t0, t0.Add(20 * time.Millisecond), t0.Add(50 * time.Millisecond), t0.Add(20 * time.Millisecond)},
		{"floor already passed", t0.Add(-time.Second), t0.Add(20 * time.Millisecond), t0.Add(5 * time.Second), t0.Add(20 * time.Millisecond)},
		{"no opening", t0, time.Time{}, time.Time{}, time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := openingFlushAt(tc.openingAt, tc.openingUntil, tc.lastFlush, now)
			require.True(t, got.Equal(tc.want), "openingFlushAt = %v, want %v", got, tc.want)
		})
	}
}

// Promotions are forced only when the periodic cadence would miss them.
func TestPromotionUrgencyOnlyWhenCadenceMissesDeadline(t *testing.T) {
	t0 := time.Unix(1000, 0)
	now := t0.Add(10 * time.Millisecond)
	nextFlush := t0.Add(time.Second)
	for _, tc := range []struct {
		name     string
		deadline time.Time
		want     time.Time
	}{
		{"cadence early enough", t0.Add(time.Minute), time.Time{}},
		{"cadence misses deadline", t0.Add(500 * time.Millisecond), t0.Add(domainUrgentFlushInterval)},
		{"deadline inside floor", t0.Add(60 * time.Millisecond), now},
		{"expired earliest does not mask later live", t0.Add(-time.Second), now},
		{"no deadline", time.Time{}, time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := promotionUrgentAt(nextFlush, t0, tc.deadline, now)
			require.True(t, got.Equal(tc.want), "promotionUrgentAt = %v, want %v", got, tc.want)
		})
	}
}

// An observation of a newly visible address with a short window carries that
// deadline to the publisher, not just an unqualified urgent signal.
func TestObserveDomainCarriesPublicationDeadline(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"short.test"}}}}
	d.live.Store(cfg)
	d.cfg = cfg
	start := time.Now()
	received := start.Add(-299900 * time.Millisecond)
	d.observeDomain("short.test.", dnsAnswer("short.test.", 300, "203.0.113.1"), received)
	d.domainUrgentMu.Lock()
	deadline := d.domainUrgentAt
	d.domainUrgentMu.Unlock()
	want := received.Add(300 * time.Second)
	require.False(t, deadline.IsZero(), "publication deadline = %v, want %v", deadline, want)
	require.True(t, deadline.Equal(want), "publication deadline = %v, want %v", deadline, want)
}

func TestObservedReplyChecksLoadedTerminalAddresses(t *testing.T) {
	dir := t.TempDir()
	d := New(Options{RuleSetDir: dir})
	const (
		name = "app.parent.test"
		edge = "edge.cdn.test."
		a    = "198.51.100.1"
		b    = "198.51.100.2"
	)
	cfg := &model.Config{Groups: []model.Group{
		{Name: "parent", Target: model.TargetDirect, Entries: []string{"parent.test"}},
		{Name: "app", Target: model.TargetDirect, Entries: []string{name}},
	}}
	d.domainFallback.Store(compile.NewDNSFallbackMatcher(cfg))
	parent, app := compile.DomainTag(cfg.Groups[0]), compile.DomainTag(cfg.Groups[1])
	raw := fmt.Appendf(nil, `{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"direct"}],
		"route":{"rules":[{"rule_set":[%q],"outbound":"direct"},{"rule_set":[%q],"outbound":"direct"}],
		"rule_set":[{"type":"local","format":"source","tag":%q,"path":%q},
		{"type":"local","format":"source","tag":%q,"path":%q}]}}`,
		parent, app, parent, filepath.Join(dir, parent+".json"), app, filepath.Join(dir, app+".json"))
	load := func(records map[string][]string) {
		t.Helper()
		for file, data := range compile.DNSRuleSets(cfg, records) {
			require.NoError(t, writeFile(dir, file, data, 0o644))
		}
		restarted, err := d.eng.ApplyCtx(engine.WithForcedRestart(t.Context()), raw)
		require.NoError(t, err, "load engine: restarted=%v", restarted)
		require.True(t, restarted, "load engine: restarted=%v", restarted)
	}
	t.Cleanup(func() { _ = d.eng.Close() })
	load(map[string][]string{"parent.test": {b}, name: {a}})
	reply := dnsAnswer(edge, 300, a)
	alias, _ := dns.NewRR(name + ". 300 IN CNAME " + edge)
	reply.Answer = append(reply.Answer, alias, dnsAnswer(edge, 300, b).Answer[0])
	route := d.observeDomainReply(name+".", reply, time.Now())
	require.NotNil(t, route.Check, "cached IP missing from one active fallback set was admitted")
	require.False(t, route.Check(), "cached IP missing from one active fallback set was admitted")
	load(map[string][]string{name: {a, b}})
	require.False(t, route.Check(), "a reply pinned to the old core used the replacement core")
	next := d.observeDomainReply(name+".", reply, time.Now())
	require.NotNil(t, next.Check, "the current core covers both terminal IPs in both sets")
	require.True(t, next.Check(), "the current core covers both terminal IPs in both sets")
	alias.Header().Ttl = 0
	next = d.observeDomainReply(name+".", reply, time.Now())
	require.NotNil(t, next.Check, "a noncacheable but already-covered answer was not ready without a wait")
	require.True(t, next.Check(), "a noncacheable but already-covered answer was not ready without a wait")
	require.Nil(t, next.Publish, "a noncacheable but already-covered answer was not ready without a wait")
	reply.Answer = append(reply.Answer, dnsAnswer(edge, 300, "198.51.100.3").Answer[0])
	next = d.observeDomainReply(name+".", reply, time.Now())
	require.NotNil(t, next.Check, "an uncovered zero-TTL alias was admitted or would wait for publication")
	require.False(t, next.Check(), "an uncovered zero-TTL alias was admitted or would wait for publication")
	require.Nil(t, next.Publish, "an uncovered zero-TTL alias was admitted or would wait for publication")
}

func TestObservedReplyDoesNotWaitForOverLimitOrScope(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{
		Groups: []model.Group{
			{Name: "ordinary", Entries: []string{"ordinary.test"}},
			{Name: "isolated", Entries: []string{"isolated.test"}},
		},
		OpenWrtScope: &model.OpenWrtScope{Group: "isolated"},
	}
	d.domainFallback.Store(compile.NewDNSFallbackMatcher(cfg))
	reply := new(dns.Msg)
	for i := 1; i <= 33; i++ {
		reply.Answer = append(reply.Answer, dnsAnswer("ordinary.test.", 300, fmt.Sprintf("198.51.100.%d", i)).Answer[0])
	}
	route := d.observeDomainReply("ordinary.test.", reply, time.Now())
	require.NotNil(t, route.Check, "an over-limit answer was admitted or would wait for publication")
	require.False(t, route.Check(), "an over-limit answer was admitted or would wait for publication")
	require.Nil(t, route.Publish, "an over-limit answer was admitted or would wait for publication")
	route = d.observeDomainReply("isolated.test.", dnsAnswer("isolated.test.", 300, "198.51.100.1"), time.Now())
	require.Nil(t, route.Check, "the dedicated scope name acquired an ordinary route check")
}

func TestDomainRetryExponentialBackoff(t *testing.T) {
	now := time.Unix(1000, 0)
	wantDelays := []struct {
		failures int
		delay    time.Duration
	}{
		{0, 30 * time.Second},
		{1, 30 * time.Second},
		{2, 60 * time.Second},
		{3, 120 * time.Second},
		{4, 240 * time.Second},
		{5, 300 * time.Second},
		{8, 300 * time.Second},
	}
	for _, tc := range wantDelays {
		errEntry := domaincache.ScheduleEntry{
			Error:               "DNS: SERVFAIL",
			AttemptedAt:         now,
			ConsecutiveFailures: tc.failures,
		}
		require.Equal(t, now.Add(tc.delay), domainRefreshAt(errEntry), "error backoff for failures=%d", tc.failures)
		require.False(t, domainRefreshDue(errEntry, now.Add(tc.delay-time.Second)), "error due early for failures=%d", tc.failures)
		require.True(t, domainRefreshDue(errEntry, now.Add(tc.delay)), "error not due at deadline for failures=%d", tc.failures)

		emptyEntry := domaincache.ScheduleEntry{
			HadAddresses:        false,
			AttemptedAt:         now,
			ConsecutiveFailures: tc.failures,
		}
		require.Equal(t, now.Add(tc.delay), domainRefreshAt(emptyEntry), "empty backoff for failures=%d", tc.failures)
	}

	// End-to-end cache transition: errors and empty answers back off, then a
	// positive answer resets backoff back to 30s on the next failure.
	clock := now
	cache := domaincache.New(func() time.Time { return clock })
	cache.SetErrorAt("retry.test", "DNS: SERVFAIL", clock)
	meta, _ := cache.ScheduleMetadata(nil)
	require.Equal(t, clock.Add(30*time.Second), domainRefreshAt(meta["retry.test"]))

	clock = clock.Add(30 * time.Second)
	cache.ObserveAt("retry.test", new(dns.Msg), "resolved", clock)
	meta, _ = cache.ScheduleMetadata(nil)
	require.Equal(t, clock.Add(60*time.Second), domainRefreshAt(meta["retry.test"]))

	clock = clock.Add(60 * time.Second)
	cache.ObserveAt("retry.test", dnsAnswer("retry.test.", 120, "203.0.113.1"), "resolved", clock)
	meta, _ = cache.ScheduleMetadata(nil)
	require.Zero(t, meta["retry.test"].ConsecutiveFailures)

	clock = clock.Add(10 * time.Second)
	cache.SetErrorAt("retry.test", "DNS: SERVFAIL", clock)
	meta, _ = cache.ScheduleMetadata(nil)
	require.Equal(t, 1, meta["retry.test"].ConsecutiveFailures)
	require.Equal(t, clock.Add(30*time.Second), domainRefreshAt(meta["retry.test"]))
}

func TestFlushDomainsFastPathAndInvalidation(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(2000, 0)
	d := New(Options{RuleSetDir: dir})
	d.domains = domaincache.New(func() time.Time { return now })

	cfg1 := &model.Config{Groups: []model.Group{{Name: "g1", Target: "direct", Entries: []string{"alpha.test"}}}}
	d.cfg = cfg1
	d.live.Store(cfg1)

	d.domains.ObserveAt("alpha.test", dnsAnswer("alpha.test.", 30, "203.0.113.1"), "resolved", now)
	require.True(t, d.flushDomains(), "initial flush failed")
	g1File := filepath.Join(dir, compile.DomainTag(cfg1.Groups[0])+".json")
	raw, err := os.ReadFile(g1File)
	require.NoError(t, err)
	require.Contains(t, string(raw), "203.0.113.1/32")
	written1 := d.Domains().WrittenAt
	require.False(t, written1.IsZero())

	// Fast-path: same cfg and unchanged revision skips rebuild and file cleanup.
	staleFile := filepath.Join(dir, compile.DomainTag(model.Group{Name: "phantom", Target: "direct", Entries: []string{"phantom.test"}})+".json")
	require.NoError(t, os.WriteFile(staleFile, []byte(`{"version":3,"rules":[]}`), 0o644))
	require.True(t, d.flushDomains(), "idle fast-path flush failed")
	require.True(t, d.Domains().WrittenAt.Equal(written1), "idle fast-path unexpectedly rewrote files")
	_, err = os.Stat(staleFile)
	require.NoError(t, err, "idle fast-path should not scan/clean rule-set dir when cfg is unchanged")

	// New IP bumps revision and bypasses fast-path.
	d.domains.ObserveAt("alpha.test", dnsAnswer("alpha.test.", 30, "203.0.113.2"), "resolved", now.Add(time.Second))
	require.True(t, d.flushDomains(), "flush after new IP failed")
	raw, err = os.ReadFile(g1File)
	require.NoError(t, err)
	require.Contains(t, string(raw), "203.0.113.2/32")
	// Write occurred, so cleanup also ran.
	_, err = os.Stat(staleFile)
	require.ErrorIs(t, err, os.ErrNotExist, "stale file should be cleaned after a write")

	// TTL expiry bumps revision inside PublicationState and bypasses fast-path.
	now = now.Add(40 * time.Second)
	require.True(t, d.flushDomains(), "flush after TTL expiry failed")
	raw, err = os.ReadFile(g1File)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "203.0.113.2/32")

	// Config pointer change bypasses fast-path, writes new group file, and cleans old group file.
	cfg2 := &model.Config{Groups: []model.Group{{Name: "g2", Target: "direct", Entries: []string{"beta.test"}}}}
	d.cfg = cfg2
	d.live.Store(cfg2)
	require.True(t, d.flushDomains(), "flush after cfg change failed")
	g2File := filepath.Join(dir, compile.DomainTag(cfg2.Groups[0])+".json")
	_, err = os.Stat(g2File)
	require.NoError(t, err, "new group DNS rule-set file missing")
	_, err = os.Stat(g1File)
	require.ErrorIs(t, err, os.ErrNotExist, "removed group DNS rule-set file was not cleaned")

	// Write error prevents fast-path until a subsequent write succeeds.
	badPath := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(badPath, []byte("x"), 0o600))
	d.opt.RuleSetDir = badPath
	d.domains.ObserveAt("beta.test", dnsAnswer("beta.test.", 30, "203.0.113.9"), "resolved", now)
	require.False(t, d.flushDomains(), "flush into non-directory should fail")
	require.NotEmpty(t, d.Domains().Error)

	// Restoring directory allows the next flush to retry and succeed even though revision did not change again.
	d.opt.RuleSetDir = dir
	require.True(t, d.flushDomains(), "flush retry after write error failed")
	require.Empty(t, d.Domains().Error)
	raw, err = os.ReadFile(g2File)
	require.NoError(t, err)
	require.Contains(t, string(raw), "203.0.113.9/32")
}

func TestDomainConfigIndexInvalidation(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg1 := &model.Config{Groups: []model.Group{{Name: "one", Target: "direct", Entries: []string{"one.test"}}}}
	cfg2 := &model.Config{Groups: []model.Group{{Name: "two", Target: "direct", Entries: []string{"two.test"}}}}

	idx1a := d.domainIndexFor(cfg1)
	idx1b := d.domainIndexFor(cfg1)
	require.Same(t, idx1a, idx1b, "same config pointer should reuse cached domainConfigIndex")
	require.Equal(t, []string{"one.test"}, idx1a.names)
	require.True(t, idx1a.dnsRuleFiles[compile.DomainTag(cfg1.Groups[0])+".json"])

	idx2 := d.domainIndexFor(cfg2)
	require.NotSame(t, idx1a, idx2, "new config pointer must invalidate cached domainConfigIndex")
	require.Equal(t, []string{"two.test"}, idx2.names)
	require.True(t, idx2.dnsRuleFiles[compile.DomainTag(cfg2.Groups[0])+".json"])
	require.False(t, idx2.dnsRuleFiles[compile.DomainTag(cfg1.Groups[0])+".json"])
}

// refreshDomainNames adapts snapshot records to refreshScheduleNames for tests.
func refreshDomainNames(cfg *model.Config, records []domaincache.Record, now time.Time) []string {
	idx := buildDomainConfigIndex(cfg)
	existing := make(map[string]domaincache.ScheduleEntry, len(records))
	for _, r := range records {
		existing[r.Name] = r.ScheduleEntry()
	}
	return refreshScheduleNames(idx, existing, now)
}

func TestFlushDomainsCleanupRollbackAndRetry(t *testing.T) {
	t.Run("rollback invalidates cleanup watermark", func(t *testing.T) {
		dir := t.TempDir()
		now := time.Unix(3000, 0)
		d := New(Options{RuleSetDir: dir})
		d.domains = domaincache.New(func() time.Time { return now })

		cfgA := &model.Config{Groups: []model.Group{{Name: "a", Target: "direct", Entries: []string{"a.test"}}}}
		cfgB := &model.Config{Groups: []model.Group{{Name: "b", Target: "direct", Entries: []string{"b.test"}}}}
		fileA := filepath.Join(dir, compile.DomainTag(cfgA.Groups[0])+".json")
		fileB := filepath.Join(dir, compile.DomainTag(cfgB.Groups[0])+".json")

		// Publish and clean config A.
		d.cfg = cfgA
		d.live.Store(cfgA)
		d.domains.ObserveAt("a.test", dnsAnswer("a.test.", 60, "203.0.113.1"), "resolved", now)
		require.True(t, d.flushDomains(), "initial flush for config A failed")
		require.FileExists(t, fileA)

		// Apply publishes config B via writeDNSLocked (outside flushDomains), then rolls back to pointer A.
		d.cfg = cfgB
		require.True(t, d.writeDNSLocked(), "writeDNSLocked for config B failed")
		require.FileExists(t, fileB)
		d.cfg = cfgA
		require.True(t, d.writeDNSLocked(), "rollback writeDNSLocked for config A failed")

		// Next flushDomains must clean B's stale file while keeping A's file.
		require.True(t, d.flushDomains(), "flushDomains after rollback failed")
		require.FileExists(t, fileA)
		_, err := os.Stat(fileB)
		require.ErrorIs(t, err, os.ErrNotExist, "stale config B file must be removed after rollback")

		// Subsequent idle flushDomains stays on the O(1) fast-path without rescanning the directory.
		phantom := filepath.Join(dir, compile.DomainTag(model.Group{Name: "phantom", Target: "direct", Entries: []string{"phantom.test"}})+".json")
		require.NoError(t, os.WriteFile(phantom, []byte(`{"version":3,"rules":[]}`), 0o644))
		writtenAt := d.Domains().WrittenAt
		require.True(t, d.flushDomains(), "idle fast-path flush after rollback cleanup failed")
		require.True(t, d.Domains().WrittenAt.Equal(writtenAt), "idle fast-path unexpectedly rewrote files")
		require.FileExists(t, phantom, "idle fast-path should not scan rule-set dir once cleaned")
	})

	t.Run("failed cleanup retries on next flush", func(t *testing.T) {
		dir := t.TempDir()
		now := time.Unix(3100, 0)
		d := New(Options{RuleSetDir: dir})
		d.domains = domaincache.New(func() time.Time { return now })

		cfgA := &model.Config{Groups: []model.Group{{Name: "a", Target: "direct", Entries: []string{"a.test"}}}}
		fileA := filepath.Join(dir, compile.DomainTag(cfgA.Groups[0])+".json")
		stale := filepath.Join(dir, compile.DomainTag(model.Group{Name: "stale", Target: "direct", Entries: []string{"stale.test"}})+".json")

		d.cfg = cfgA
		d.live.Store(cfgA)
		require.True(t, d.writeDNSLocked(), "writeDNSLocked failed")
		require.FileExists(t, fileA)
		require.NoError(t, os.WriteFile(stale, []byte(`{"version":3,"rules":[]}`), 0o644))

		// Point RuleSetDir to a missing directory while writeDNSFilesLocked hits its fast-path;
		// cleanDNSFilesLocked fails and must leave domainCleanedCfg unset.
		d.opt.RuleSetDir = filepath.Join(dir, "missing")
		require.True(t, d.flushDomains(), "flushDomains with clean failure should still report published files ok")
		d.domainMu.Lock()
		cleaned := d.domainCleanedCfg
		d.domainMu.Unlock()
		require.Nil(t, cleaned, "failed cleanup must leave domainCleanedCfg unset for retry")

		// Restore RuleSetDir; next flushDomains must retry cleanup and remove the stale file.
		d.opt.RuleSetDir = dir
		require.True(t, d.flushDomains(), "retry flushDomains failed")
		_, err := os.Stat(stale)
		require.ErrorIs(t, err, os.ErrNotExist, "stale file should be removed once cleanup succeeds")
		require.FileExists(t, fileA)
		d.domainMu.Lock()
		cleaned = d.domainCleanedCfg
		d.domainMu.Unlock()
		require.Same(t, cfgA, cleaned, "successful cleanup should record domainCleanedCfg")
	})
}

func TestResetDomainGenerationResetsBackoff(t *testing.T) {
	now := time.Unix(4000, 0)
	d := New(Options{RuleSetDir: t.TempDir()})
	d.domains = domaincache.New(func() time.Time { return now })

	for i := range 5 {
		d.domains.SetErrorAt("failing.test", "DNS: SERVFAIL", now.Add(time.Duration(i)*time.Second))
	}
	meta, _ := d.domains.ScheduleMetadata(nil)
	require.Equal(t, 5, meta["failing.test"].ConsecutiveFailures)
	require.Equal(t, now.Add(4*time.Second+domainRetryCap), domainRefreshAt(meta["failing.test"]))

	d.resetDomainGeneration()

	meta, _ = d.domains.ScheduleMetadata(nil)
	require.Zero(t, meta["failing.test"].ConsecutiveFailures)
	require.Equal(t, now.Add(4*time.Second+domainRetryFloor), domainRefreshAt(meta["failing.test"]))
}

func TestFailoverDNSSwitchResetsDomainRetryBackoff(t *testing.T) {
	const raw = `{"log":{"disabled":true},"outbounds":[
		{"type":"direct","tag":"direct"},
		{"type":"direct","tag":"vpn1"},
		{"type":"direct","tag":"vpn2"},
		{"type":"direct","tag":"other1"},
		{"type":"direct","tag":"other2"},
		{"type":"selector","tag":"sel-vpn1","outbounds":["vpn1","vpn2"]},
		{"type":"selector","tag":"sel-other1","outbounds":["other1","other2"]}
	]}`
	now := time.Unix(5000, 0)
	d := New(Options{RuleSetDir: t.TempDir()})
	t.Cleanup(func() { _ = d.eng.Close() })
	_, err := d.eng.Apply([]byte(raw))
	require.NoError(t, err)

	d.domains = domaincache.New(func() time.Time { return now })
	d.cfg = &model.Config{
		Connections: []model.Connection{
			{ID: "vpn1", Name: "VPN 1"},
			{ID: "vpn2", Name: "VPN 2"},
			{ID: "other1", Name: "Other 1"},
			{ID: "other2", Name: "Other 2"},
		},
		DNS:      model.DNS{Route: "connection", Connection: "vpn1"},
		Failover: model.Failover{DownAfter: 1, UpAfter: 1},
	}
	d.failover.chains = []compile.FailoverChain{
		{ID: "vpn1", Tag: "sel-vpn1", Chain: []string{"vpn1", "vpn2"}},
		{ID: "other1", Tag: "sel-other1", Chain: []string{"other1", "other2"}},
	}
	d.failover.active["vpn1"] = "vpn1"
	d.failover.active["other1"] = "other1"

	seedBackoff := func(at time.Time) {
		for i := range 5 {
			d.domains.SetErrorAt("failing.test", "DNS: SERVFAIL", at.Add(time.Duration(i-5)*time.Second))
		}
		d.domains.ObserveAt("healthy.test", dnsAnswer("healthy.test.", 600, "203.0.113.10"), "resolved", at.Add(-time.Second))
		select {
		case <-d.domainWake:
		default:
		}
	}

	sched := &domainScheduler{d: d, inflight: map[string]bool{}}

	seedBackoff(now)
	routeGen := d.domainDNSRouteGen.Load()
	meta, _ := d.domains.ScheduleMetadata(nil)
	require.Equal(t, 5, meta["failing.test"].ConsecutiveFailures)
	sched.syncDNSRouteGen(meta, routeGen)
	require.Empty(t, domainRefreshQueueFor([]string{"failing.test", "healthy.test"}, meta, nil, now, sched.retryDueNow))

	// Switching an unrelated connection must not reset backoff or wake the scheduler.
	d.failover.health["other1"] = &health{}
	d.failover.health["other1"].record(false, 0, "down", now.Add(-10*time.Second))
	d.failover.health["other2"] = &health{}
	d.failover.health["other2"].record(true, 10*time.Millisecond, "", now.Add(-10*time.Second))
	d.mu.Lock()
	d.switchLocked(now)
	d.mu.Unlock()
	require.Equal(t, "other2", d.failover.active["other1"])
	meta, _ = d.domains.ScheduleMetadata(nil)
	require.Equal(t, 5, meta["failing.test"].ConsecutiveFailures, "unrelated switch must not reset backoff")
	require.Empty(t, d.domainWake, "unrelated switch must not wake domain scheduler")

	// Capture routeGen for an in-flight lookup started on the old outbound before
	// the failover switch.
	d.resetDomainGeneration()
	gen := d.domainGeneration.Load()
	oldRouteGen := d.domainDNSRouteGen.Load()
	inFlightRes, ok := d.domains.Reserve("failing.test", false)
	require.True(t, ok)

	// Switching the DNS failover connection via regular failover resets backoff and wakes the scheduler.
	d.failover.health["vpn1"] = &health{}
	d.failover.health["vpn1"].record(false, 0, "down", now.Add(-10*time.Second))
	d.failover.health["vpn2"] = &health{}
	d.failover.health["vpn2"].record(true, 10*time.Millisecond, "", now.Add(-10*time.Second))
	d.mu.Lock()
	d.switchLocked(now)
	d.mu.Unlock()
	require.Equal(t, "vpn2", d.failover.active["vpn1"])
	require.Len(t, d.domainWake, 1, "DNS failover switch must wake domain scheduler")
	<-d.domainWake

	// If the old in-flight lookup fails AFTER the failover switch, it must not
	// re-impose failure backoff and must wake the scheduler for immediate retry.
	d.commitScheduledDomainForRoute(gen, oldRouteGen, inFlightRes, nil, "DNS: SERVFAIL", now.Add(time.Second))
	require.Len(t, d.domainWake, 1, "stale in-flight failure should wake scheduler to retry on new outbound")
	<-d.domainWake

	routeGen = d.domainDNSRouteGen.Load()
	meta, _ = d.domains.ScheduleMetadata(nil)
	require.Zero(t, meta["failing.test"].ConsecutiveFailures, "stale in-flight failure must not re-impose backoff")
	sched.syncDNSRouteGen(meta, routeGen)
	queue := domainRefreshQueueFor([]string{"failing.test", "healthy.test"}, meta, nil, now, sched.retryDueNow)
	require.Equal(t, []string{"failing.test"}, queue, "failed domain must become due immediately after DNS failover switch")

	// Once dispatched on the new outbound, a new failure resumes normal floor backoff (30s).
	delete(sched.retryDueNow, "failing.test")
	newRouteGen := d.domainDNSRouteGen.Load()
	newRes, ok := d.domains.Reserve("failing.test", false)
	require.True(t, ok)
	afterSwitch := now.Add(2 * time.Second)
	d.commitScheduledDomainForRoute(gen, newRouteGen, newRes, nil, "DNS: SERVFAIL", afterSwitch)
	routeGen = d.domainDNSRouteGen.Load()
	meta, _ = d.domains.ScheduleMetadata(nil)
	require.Equal(t, 1, meta["failing.test"].ConsecutiveFailures)
	sched.syncDNSRouteGen(meta, routeGen)
	require.Equal(t, afterSwitch.Add(domainRetryFloor), domainRefreshAtFor("failing.test", meta["failing.test"], sched.retryDueNow))

	// DNS recovery switch path (switchDNSRecoveryLocked) also resets backoff and wakes the scheduler.
	later := now.Add(10 * time.Minute)
	d.failover.active["vpn1"] = "vpn1"
	require.True(t, d.eng.Select("sel-vpn1", "vpn1"))
	seedBackoff(later)
	meta, _ = d.domains.ScheduleMetadata(nil)
	require.Equal(t, 6, meta["failing.test"].ConsecutiveFailures)

	results := map[string]probeResult{
		"vpn1": {recovery: recoveryFailed},
		"vpn2": {recovery: recoveryReached},
	}
	d.mu.Lock()
	d.switchDNSRecoveryLocked(results, later)
	d.switchDNSRecoveryLocked(results, later.Add(2*time.Second))
	d.mu.Unlock()
	require.Equal(t, "vpn2", d.failover.active["vpn1"])
	require.Len(t, d.domainWake, 1, "DNS recovery switch must wake domain scheduler")
	<-d.domainWake

	routeGen = d.domainDNSRouteGen.Load()
	meta, _ = d.domains.ScheduleMetadata(nil)
	require.Zero(t, meta["failing.test"].ConsecutiveFailures)
	sched.syncDNSRouteGen(meta, routeGen)
	queue = domainRefreshQueueFor([]string{"failing.test", "healthy.test"}, meta, nil, later.Add(2*time.Second), sched.retryDueNow)
	require.Equal(t, []string{"failing.test"}, queue, "failed domain must become due immediately after DNS recovery switch")
}

func TestScheduleMetadataRouteGenRaceDoesNotSkipRetryReset(t *testing.T) {
	now := time.Unix(7000, 0)
	d := New(Options{RuleSetDir: t.TempDir()})
	d.domains = domaincache.New(func() time.Time { return now })
	d.cfg = &model.Config{
		DNS:    model.DNS{Route: "connection", Connection: "vpn1"},
		Groups: []model.Group{{Name: "G1", Target: "direct", Entries: []string{"raced.test"}}},
	}
	d.live.Store(d.cfg)
	sched := &domainScheduler{d: d, inflight: map[string]bool{}}

	// 1. Scheduler reads routeGen before ScheduleMetadata while raced.test is still healthy.
	d.domains.ObserveAt("raced.test", dnsAnswer("raced.test.", 600, "203.0.113.5"), "resolved", now)
	staleGen := d.domainDNSRouteGen.Load()
	staleMeta, _ := d.domains.ScheduleMetadata(nil)

	// 2. Before syncDNSRouteGen runs (e.g., during flushIfDue), raced.test fails
	// on the old outbound and failover bumps domainDNSRouteGen.
	d.domains.SetErrorAt("raced.test", "DNS: SERVFAIL", now.Add(time.Second))
	d.resetDomainRetryBackoff()
	<-d.domainWake
	require.Greater(t, d.domainDNSRouteGen.Load(), staleGen)

	// 3. Passing the stale snapshot's generation to syncDNSRouteGen must NOT
	// advance sched.dnsRouteGen to the new generation.
	sched.syncDNSRouteGen(staleMeta, staleGen)
	require.Equal(t, staleGen, sched.dnsRouteGen, "syncDNSRouteGen must not advance past snapshot's generation")
	require.Empty(t, sched.retryDueNow)

	// 4. Re-reading routeGen before ScheduleMetadata observes the new generation
	// and marks raced.test immediately due.
	freshGen := d.domainDNSRouteGen.Load()
	freshMeta, _ := d.domains.ScheduleMetadata(nil)
	sched.syncDNSRouteGen(freshMeta, freshGen)
	require.Equal(t, freshGen, sched.dnsRouteGen)
	queue := domainRefreshQueueFor([]string{"raced.test"}, freshMeta, nil, now.Add(time.Second), sched.retryDueNow)
	require.Equal(t, []string{"raced.test"}, queue, "failed domain must become due immediately after re-reading ScheduleMetadata")
}

func TestStaleRouteGenDNSResultsDoNotImposeBackoff(t *testing.T) {
	now := time.Unix(6000, 0)
	d := New(Options{RuleSetDir: t.TempDir()})
	d.domains = domaincache.New(func() time.Time { return now })
	d.cfg = &model.Config{
		DNS: model.DNS{Route: "connection", Connection: "vpn1"},
		Groups: []model.Group{
			{Name: "G1", Target: "direct", Entries: []string{"zero-ttl.test", "manual.test"}},
		},
	}
	d.live.Store(d.cfg)
	d.resetDomainGeneration()
	gen := d.domainGeneration.Load()

	// 1. Scheduled lookup: a stale-routeGen response with TTL=0 (which
	// domaincache rejects as non-cacheable) must NOT record a failure/backoff.
	oldRouteGen := d.domainDNSRouteGen.Load()
	res, ok := d.domains.Reserve("zero-ttl.test", false)
	require.True(t, ok)

	// Simulate failover switch incrementing domainDNSRouteGen.
	d.resetDomainRetryBackoff()
	<-d.domainWake

	zeroTTL := dnsAnswer("zero-ttl.test.", 0, "203.0.113.10")
	d.commitScheduledDomainForRoute(gen, oldRouteGen, res, zeroTTL, "", now.Add(time.Second))
	require.Len(t, d.domainWake, 1, "stale TTL=0 response should wake scheduler for retry")
	<-d.domainWake

	meta, _ := d.domains.ScheduleMetadata(nil)
	require.Zero(t, meta["zero-ttl.test"].ConsecutiveFailures, "stale TTL=0 response must not impose failure backoff")
	require.False(t, meta["zero-ttl.test"].HadAddresses)

	// Also verify owner-mismatch / CNAME-mismatch stale response does not impose backoff.
	res2, ok := d.domains.Reserve("zero-ttl.test", false)
	require.True(t, ok)
	wrongOwner := dnsAnswer("other.test.", 60, "203.0.113.11")
	d.commitScheduledDomainForRoute(gen, oldRouteGen, res2, wrongOwner, "", now.Add(2*time.Second))
	require.Len(t, d.domainWake, 1)
	<-d.domainWake
	meta, _ = d.domains.ScheduleMetadata(nil)
	require.Zero(t, meta["zero-ttl.test"].ConsecutiveFailures, "stale mismatched-owner response must not impose failure backoff")

	// 2. Manual RefreshDomains(..., preview=false): a stale-routeGen failure
	// finishing after failover switch must NOT record a failure/backoff.
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := &dns.Server{
		Net: "udp",
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			resp := new(dns.Msg)
			resp.SetReply(r)
			resp.Rcode = dns.RcodeServerFailure
			_ = w.WriteMsg(resp)
		}),
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	srv.PacketConn = pc
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	d.cfg.DNS = model.DNS{
		Route:      "direct",
		Upstreams:  []string{"udp://" + pc.LocalAddr().String()},
		Listen:     "127.0.0.1:0",
		Connection: "vpn1",
	}
	d.live.Store(d.cfg)

	done := make(chan error, 1)
	go func() {
		_, err := d.RefreshDomains(t.Context(), []string{"manual.test"}, false)
		done <- err
	}()

	select {
	case <-started:
	case err := <-done:
		require.FailNowf(t, "RefreshDomains returned before reaching upstream", "err=%v", err)
	case <-time.After(3 * time.Second):
		require.FailNow(t, "timed out waiting for RefreshDomains upstream query")
	}
	// Failover switch happens while manual RefreshDomains lookup is in flight.
	d.resetDomainRetryBackoff()
	<-d.domainWake
	close(release)

	require.NoError(t, <-done)
	meta, _ = d.domains.ScheduleMetadata(nil)
	require.Zero(t, meta["manual.test"].ConsecutiveFailures, "stale manual RefreshDomains failure must not impose backoff")
	require.Empty(t, meta["manual.test"].Error, "stale manual RefreshDomains failure must not record error")
}
