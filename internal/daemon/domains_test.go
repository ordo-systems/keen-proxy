package daemon

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestDomainsObserveAndReconcile(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"example.com"}}}}
	d.live.Store(cfg)
	d.cfg = cfg
	m := new(dns.Msg)
	rr, _ := dns.NewRR("www.example.com. 60 IN A 203.0.113.9")
	m.Answer = []dns.RR{rr}
	d.observeDomain("www.example.com.", m)
	d.flushDomains()
	if len(d.Domains().Records) != 1 {
		t.Fatal("observation lost")
	}
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json"))
	if err != nil || !strings.Contains(string(raw), "203.0.113.9") {
		t.Fatalf("%s %v", raw, err)
	}
	changed := &model.Config{Groups: []model.Group{{Name: "other", Target: "direct", Entries: []string{"other.test"}}}}
	d.live.Store(changed)
	d.cfg = changed
	d.flushDomains()
	if len(d.Domains().Records) != 0 {
		t.Fatal("old group observations exposed")
	}
	if _, err = d.RefreshDomains(context.Background(), []string{"example.com"}, false); err == nil {
		t.Fatal("refresh of removed domain accepted")
	}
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
	if _, err := d.RefreshDomains(ctx, []string{"draft.test"}, true); err == nil {
		t.Fatal("cancellation ignored")
	}
	if len(d.Domains().Records) != 0 {
		t.Fatal("preview escaped into active cache")
	}
}

func TestDomainRefreshDue(t *testing.T) {
	now := time.Unix(1000, 0)
	live := []domaincache.Address{{IP: "203.0.113.9", ExpiresAt: now.Add(time.Minute)}}
	for _, tc := range []struct {
		name string
		r    domaincache.Record
		want bool
	}{
		{"recent error with live addresses", domaincache.Record{Error: "DNS failure", HadAddresses: true, Addresses: live, RenewAt: now.Add(time.Minute), AttemptedAt: now.Add(-29 * time.Second)}, false},
		{"error retry at floor with live addresses", domaincache.Record{Error: "DNS failure", HadAddresses: true, Addresses: live, RenewAt: now.Add(time.Minute), AttemptedAt: now.Add(-30 * time.Second)}, true},
		{"recent empty answer", domaincache.Record{AttemptedAt: now.Add(-29 * time.Second)}, false},
		{"empty answer at floor", domaincache.Record{AttemptedAt: now.Add(-30 * time.Second)}, true},
		{"known positive before renewal", domaincache.Record{HadAddresses: true, Addresses: live, RenewAt: now.Add(5 * time.Second)}, false},
		{"known positive at renewal", domaincache.Record{HadAddresses: true, Addresses: live, RenewAt: now}, true},
		{"positive without renewal metadata", domaincache.Record{HadAddresses: true, Addresses: live}, true},
		{"never attempted", domaincache.Record{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := domainRefreshDue(tc.r, now); got != tc.want {
				t.Fatalf("due = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDomainRefreshQueueOrdersByDeadlineAndReservesRetry(t *testing.T) {
	now := time.Unix(1000, 0)
	live := []domaincache.Address{{IP: "203.0.113.9", ExpiresAt: now.Add(time.Minute)}}
	existing := map[string]domaincache.Record{
		"short.test":       {HadAddresses: true, RenewAt: now, AnswerExpiresAt: now.Add(500 * time.Millisecond)},
		"earlier.test":     {HadAddresses: true, RenewAt: now.Add(-time.Second), AnswerExpiresAt: now.Add(4 * time.Second)},
		"long.test":        {HadAddresses: true, RenewAt: now.Add(time.Minute)},
		"error.test":       {Error: "DNS: SERVFAIL", HadAddresses: true, Addresses: live, RenewAt: now.Add(time.Minute), AttemptedAt: now.Add(-31 * time.Second)},
		"empty.test":       {HadAddresses: false, AttemptedAt: now.Add(-31 * time.Second)},
		"fresh-empty.test": {HadAddresses: false, AttemptedAt: now.Add(-10 * time.Second)},
		"never.test":       {},
	}
	names := []string{"short.test", "earlier.test", "long.test", "error.test", "empty.test", "fresh-empty.test", "never.test"}
	queue := domainRefreshQueue(names, existing, nil, now)
	want := []string{"short.test", "earlier.test", "empty.test", "error.test", "never.test"}
	if !slices.Equal(queue, want) {
		t.Fatalf("queue = %v, want %v", queue, want)
	}
	// Two free slots filled by live records still leave one for a due retry.
	picked := pickDomainRefreshes(queue, existing, 2, false)
	if wantPicked := []string{"short.test", "empty.test"}; !slices.Equal(picked, wantPicked) {
		t.Fatalf("picked = %v, want %v", picked, wantPicked)
	}
	// A retry already inside the wave is not displaced.
	picked = pickDomainRefreshes(queue, existing, 3, false)
	if wantPicked := []string{"short.test", "earlier.test", "empty.test"}; !slices.Equal(picked, wantPicked) {
		t.Fatalf("picked = %v, want %v", picked, wantPicked)
	}
	// When one slot frees up, a retry already in flight satisfies the reservation.
	if picked := pickDomainRefreshes(queue, existing, 1, true); !slices.Equal(picked, []string{"short.test"}) {
		t.Fatalf("picked = %v, want the shortest remaining TTL", picked)
	}
}

func TestShortDomainTTLRefreshesBeforeExpiry(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	addr, err := dns.NewRR("cdn.test. 4 IN A 203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	alias, err := dns.NewRR("short.test. 60 IN CNAME cdn.test.")
	if err != nil {
		t.Fatal(err)
	}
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
	if err != nil || len(initial.Records) != 2 || len(initial.Records[0].Addresses) != 0 || len(initial.Records[1].Addresses) != 1 {
		t.Fatalf("initial DNS records: %+v, %v", initial.Records, err)
	}
	before := initial.Records[1].Addresses[0].ExpiresAt
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	go d.runDomains(ctx)
	for {
		select {
		case <-ctx.Done():
			t.Fatal("four-second DNS answer was not refreshed before it expired")
		case <-ticker.C:
			records := d.Domains().Records
			if !records[0].AttemptedAt.Equal(initial.Records[0].AttemptedAt) {
				t.Fatal("empty answer retried before the retry interval")
			}
			if len(records[1].Addresses) == 0 || !time.Now().Before(before) {
				t.Fatal("four-second DNS answer was not refreshed before it expired")
			}
			if records[1].Addresses[0].ExpiresAt.After(before) {
				return
			}
		}
	}
}

func TestDomainSchedulerRefreshesDueNameDuringSlowQuery(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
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
		if !time.Now().Before(deadline) {
			t.Fatal("due name was not refreshed while the slow query was still running")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if slowQueries.Load() != 1 || fastQueries.Load() != 1 {
		t.Fatalf("queries: slow=%d fast=%d, want one each", slowQueries.Load(), fastQueries.Load())
	}
}

func TestDomainSchedulerRefreshesOneSecondTTLBetweenScans(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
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
	d.observeDomain("short.test.", m)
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
			if !time.Now().Before(deadline) {
				t.Fatal("one-second answer was only renewed after it expired")
			}
			return
		}
		if !time.Now().Before(deadline) {
			t.Fatal("one-second answer was not renewed before it expired")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRefreshStopsUnusedObservedNames(t *testing.T) {
	now := time.Now()
	cfg := &model.Config{Groups: []model.Group{{Entries: []string{"example.com"}}}}
	records := []domaincache.Record{{Name: "old.example.com", ObservedAt: now.Add(-11 * time.Minute)}, {Name: "new.example.com", ObservedAt: now.Add(-time.Minute)}}
	names := refreshDomainNames(cfg, records, now)
	if containsName(names, "old.example.com") || !containsName(names, "new.example.com") || !containsName(names, "example.com") {
		t.Fatal(names)
	}
}
func TestSameDomainDifferentGroupsIsConflict(t *testing.T) {
	cfg := &model.Config{Groups: []model.Group{{Name: "one", Target: "direct", Entries: []string{"example.com"}}, {Name: "two", Target: "block", Entries: []string{"example.com"}}}}
	records := []domaincache.Record{{Name: "example.com", Addresses: []domaincache.Address{{IP: "203.0.113.1"}}}}
	if len(domainConflicts(cfg, records)["203.0.113.1"]) != 2 {
		t.Fatal("same name hides group ambiguity")
	}
	note := dnsRouteNote(cfg, records, compile.DomainTag(cfg.Groups[0]), "203.0.113.1")
	if !strings.Contains(note, "example.com") || !strings.Contains(note, "ambiguous") {
		t.Fatal(note)
	}
}

func TestDomainResolutionInFlightCancellation(t *testing.T) {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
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
		t.Fatal("no DNS request")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled resolution succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("in-flight DNS did not cancel")
	}
	if len(d.domainSlots) != 0 {
		t.Fatal("resolution slots leaked")
	}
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
			if len(records) != 1 {
				t.Fatalf("records = %d, want one attempt", len(records))
			}
			r := records[0]
			if got := r.AnswerExpiresAt.Sub(received); got != time.Duration(tc.ttl)*time.Second {
				t.Fatalf("answer expiry starts %v after receipt, want %v from the wire", got, time.Duration(tc.ttl)*time.Second)
			}
			if !tc.live {
				if len(r.Addresses) != 0 {
					t.Fatalf("published %d addresses after the reply expired behind the lock", len(r.Addresses))
				}
				return
			}
			if len(r.Addresses) != 1 || r.Addresses[0].ExpiresAt.Sub(received) != time.Duration(tc.ttl)*time.Second {
				t.Fatalf("addresses = %+v, want one with the receipt-based expiry", r.Addresses)
			}
		})
	}
}

func TestPickSaturatedRefreshes(t *testing.T) {
	existing := map[string]domaincache.Record{"kept.test": {HadAddresses: true, RenewAt: time.Unix(999, 0)}}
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
			if !slices.Equal(picked, tc.want) || probed != tc.wantProbe {
				t.Fatalf("picked = %v, probed = %v, want %v, %v", picked, probed, tc.want, tc.wantProbe)
			}
		})
	}
}

func TestDomainSchedulerPacesAdmissionWhenCacheFull(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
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
	if d.domains.Size() != domaincache.MaxRecords {
		t.Fatalf("seeded cache size = %d", d.domains.Size())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	go d.runDomains(ctx)
	deadline := start.Add(3 * time.Second)
	for time.Now().Before(deadline) && (probeQueries.Load() == 0 || renewalQueries.Load() == 0) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := probeQueries.Load(); got != 1 {
		t.Fatalf("saturated cache probed %d unknown names, want exactly one", got)
	}
	if renewalQueries.Load() == 0 {
		t.Fatal("retained short-TTL name was not renewed while the cache was full")
	}
	// Completing the probe must not start an evict/resolve loop for the
	// configured names that do not fit in the cache.
	time.Sleep(300 * time.Millisecond)
	if got := probeQueries.Load(); got != 1 {
		t.Fatalf("saturated cache probed %d unknown names, want one", got)
	}
	if got := renewalQueries.Load(); got > 1 {
		t.Fatalf("retained name renewed %d times, want one", got)
	}
	if got := d.domains.Size(); got != domaincache.MaxRecords {
		t.Fatalf("cache size = %d after paced admission, want %d", got, domaincache.MaxRecords)
	}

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
	t.Fatalf("new configuration did not warm both names: %+v", d.domains.Snapshot(newNames))
}
