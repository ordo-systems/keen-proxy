package daemon

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/ndms"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/require"
)

func exchangeA(t *testing.T, addr, name string) *dns.Msg {
	t.Helper()
	r, _, err := new(dns.Client).Exchange(new(dns.Msg).SetQuestion(dns.Fqdn(name), dns.TypeA), addr)
	require.NoError(t, err)
	return r
}

func TestNDMSDNSServingManualOverrideAndDisable(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) {
		return []ndms.DNSHost{
			{Domain: "router.home.arpa", Address: "192.168.1.1"},
			{Domain: "nas.home.arpa", Address: "192.168.1.10"},
			{Domain: "v6.home.arpa", Address: "2001:db8::1"},
			{Domain: "loop.home.arpa", Address: "127.0.0.1"},
			{Domain: "*.wild.home.arpa", Address: "192.168.1.99"},
		}, ""
	}

	d.mu.Lock()
	defer d.closeDNSLocked()
	d.dnsAdmission.Resume()
	cfg := &model.Config{
		DNS: model.DNS{
			Listen:      "127.0.0.1:0",
			NDMSRecords: true,
			Records:     []model.DNSRecord{{Name: "nas.home.arpa", IP: "192.168.1.55"}},
		},
	}
	hosts, reason := d.pollNDMSDNS(t.Context())
	d.ndmsDNS.observe(hosts, reason)
	d.cfg = cfg
	d.rebuildLocalDNSLocked()
	require.NoError(t, d.reconcileProtectedDNSLocked(cfg, 0, netfilter.Plan{}, false, false, startupTiming{}))
	addr := d.dns.Addr()
	d.mu.Unlock()

	r := exchangeA(t, addr, "router.home.arpa")
	require.Len(t, r.Answer, 1)
	require.Equal(t, "192.168.1.1", r.Answer[0].(*dns.A).A.String())

	r = exchangeA(t, addr, "nas.home.arpa")
	require.Len(t, r.Answer, 1)
	require.Equal(t, "192.168.1.55", r.Answer[0].(*dns.A).A.String(), "manual record must override NDMS record")

	for _, ignored := range []string{"v6.home.arpa", "loop.home.arpa", "a.wild.home.arpa"} {
		require.Equal(t, dns.RcodeServerFailure, exchangeA(t, addr, ignored).Rcode, "invalid/non-IPv4 NDMS record %s must not be served", ignored)
	}

	st := d.NDMSLocalDNS(t.Context())
	require.Equal(t, "ready", st.State)
	require.Empty(t, st.Reason)
	require.Equal(t, []model.DNSRecord{
		{Name: "router.home.arpa", IP: "192.168.1.1"},
		{Name: "nas.home.arpa", IP: "192.168.1.10"},
	}, st.Records)

	// Disabling NDMSRecords stops serving imported records while preserving preview.
	d.mu.Lock()
	off := &model.Config{
		DNS: model.DNS{
			Listen:      "127.0.0.1:0",
			NDMSRecords: false,
			Records:     []model.DNSRecord{{Name: "nas.home.arpa", IP: "192.168.1.55"}},
		},
	}
	d.cfg = off
	d.rebuildLocalDNSLocked()
	require.NoError(t, d.reconcileProtectedDNSLocked(off, 0, netfilter.Plan{}, false, false, startupTiming{}))
	addr = d.dns.Addr()
	d.mu.Unlock()

	require.Equal(t, dns.RcodeServerFailure, exchangeA(t, addr, "router.home.arpa").Rcode)
	r = exchangeA(t, addr, "nas.home.arpa")
	require.Len(t, r.Answer, 1)
	require.Equal(t, "192.168.1.55", r.Answer[0].(*dns.A).A.String())

	// Preview when disabled reads on demand without mutating active serving localDNS.
	preview := d.NDMSLocalDNS(t.Context())
	require.Equal(t, "ready", preview.State)
	require.Len(t, preview.Records, 2)
	require.Equal(t, dns.RcodeServerFailure, exchangeA(t, addr, "router.home.arpa").Rcode)
}

func TestNDMSDNSWatchdogUpdatesWithoutRestartAndUpdatesDomainSets(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)

	var currentHosts atomic.Value
	currentHosts.Store([]ndms.DNSHost{{Domain: "nas.example.com", Address: "192.168.1.10"}})
	var currentReason atomic.Value
	currentReason.Store("")
	var pollCount atomic.Int32

	d.readNDMS = func(context.Context) (ndmsSnapshot, string) { return ndmsSnapshot{}, "" }
	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) {
		pollCount.Add(1)
		return currentHosts.Load().([]ndms.DNSHost), currentReason.Load().(string)
	}

	base := quietConfig(t)
	base.DNS.Listen = "127.0.0.1:0"
	base.DNS.Upstreams = []string{"udp://127.0.0.1:1"}
	base.DNS.Fallback = "127.0.0.1:1"
	base.DNS.NDMSRecords = false
	base.Groups = []model.Group{{Name: "work", Target: model.TargetDirect, Entries: []string{"example.com"}}}
	require.NoError(t, d.Apply(t.Context(), base))

	// When disabled, watchdog must not poll NDMS DNS.
	d.watch(t.Context())
	require.Equal(t, int32(0), pollCount.Load(), "watchdog must not poll RCI when ndms_records is disabled")

	d.domains.Observe("nas.example.com", dnsAnswer("nas.example.com", 300, "203.0.113.7"), "observed")
	d.domains.Observe("www.example.com", dnsAnswer("www.example.com", 300, "203.0.113.8"), "observed")
	require.True(t, d.flushDomains())

	published := func() string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, compile.DomainTag(base.Groups[0])+".json"))
		require.NoError(t, err)
		return string(raw)
	}
	require.Contains(t, published(), "203.0.113.7")

	// Enable NDMSRecords via Apply: polls immediately and excludes nas.example.com from routing.
	next := d.Config()
	next.DNS.NDMSRecords = true
	require.NoError(t, d.Apply(t.Context(), next))
	require.NotContains(t, published(), "203.0.113.7", "imported NDMS record must exclude domain from routing")
	require.Contains(t, published(), "203.0.113.8")

	d.mu.Lock()
	listenerBefore := d.dns
	addr := d.dns.Addr()
	d.mu.Unlock()

	r := exchangeA(t, addr, "nas.example.com")
	require.Len(t, r.Answer, 1)
	require.Equal(t, "192.168.1.10", r.Answer[0].(*dns.A).A.String())

	// Watchdog poll updates record IP and adds a new host without restarting the DNS listener.
	currentHosts.Store([]ndms.DNSHost{
		{Domain: "nas.example.com", Address: "192.168.1.20"},
		{Domain: "www.example.com", Address: "192.168.1.30"},
	})
	d.watch(t.Context())

	d.mu.Lock()
	require.Same(t, listenerBefore, d.dns, "watchdog NDMS DNS update must not restart DNS listener")
	d.mu.Unlock()

	r = exchangeA(t, addr, "nas.example.com")
	require.Len(t, r.Answer, 1)
	require.Equal(t, "192.168.1.20", r.Answer[0].(*dns.A).A.String())
	require.NotContains(t, published(), "203.0.113.8", "newly imported NDMS record must be excluded from domain rule sets")

	// RCI failure preserves last known records and reports stale state.
	currentReason.Store(ndms.ReasonRead)
	d.watch(t.Context())
	st := d.NDMSLocalDNS(t.Context())
	require.Equal(t, "stale", st.State)
	require.Equal(t, ndms.ReasonRead, st.Reason)
	require.Len(t, st.Records, 2)
	r = exchangeA(t, addr, "nas.example.com")
	require.Len(t, r.Answer, 1)
	require.Equal(t, "192.168.1.20", r.Answer[0].(*dns.A).A.String())

	// Removing all NDMS hosts restores cached routing IPs on next poll.
	currentReason.Store("")
	currentHosts.Store([]ndms.DNSHost{})
	d.watch(t.Context())
	require.Equal(t, dns.RcodeServerFailure, exchangeA(t, addr, "nas.example.com").Rcode)
	require.Contains(t, published(), "203.0.113.7")
	require.Contains(t, published(), "203.0.113.8")
	st = d.NDMSLocalDNS(t.Context())
	require.Equal(t, "ready", st.State)
	require.Empty(t, st.Records)
}

func TestNDMSDNSFakeIPPoolFiltering(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) {
		return []ndms.DNSHost{
			{Domain: "lan.home.arpa", Address: "192.168.1.10"},
			{Domain: "pool.home.arpa", Address: "198.18.0.42"},
		}, ""
	}
	d.mu.Lock()
	cfg := &model.Config{
		Intercept: model.Intercept{Mode: model.InterceptTProxy},
		DNS:       model.DNS{NDMSRecords: true},
		Groups:    []model.Group{{Name: "Work", Target: model.TargetDirect, FakeIP: true, Entries: []string{"work.example"}}},
	}
	cfg.Defaults()
	hosts, reason := d.pollNDMSDNS(t.Context())
	d.ndmsDNS.observe(hosts, reason)
	d.cfg = cfg
	d.rebuildLocalDNSLocked()
	d.mu.Unlock()

	ip, ok := d.lookupLocalDNS("lan.home.arpa")
	require.True(t, ok)
	require.Equal(t, "192.168.1.10", ip.String())

	_, ok = d.lookupLocalDNS("pool.home.arpa")
	require.False(t, ok, "NDMS record overlapping active FakeIP pool must be filtered out")

	st := d.NDMSLocalDNS(t.Context())
	require.Equal(t, "ready", st.State)
	require.Equal(t, []model.DNSRecord{{Name: "lan.home.arpa", IP: "192.168.1.10"}}, st.Records)
}

func TestNDMSDNSRollbackRestoresLocalDNS(t *testing.T) {
	holdMemoryLimit(t)
	runner := &gateRunner{}
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
	t.Cleanup(d.shutdown)

	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) {
		return []ndms.DNSHost{{Domain: "router.home.arpa", Address: "192.168.1.1"}}, ""
	}

	base := quietConfig(t)
	base.DNS.NDMSRecords = false
	base.DNS.Records = []model.DNSRecord{{Name: "manual.home.arpa", IP: "192.168.1.50"}}
	require.NoError(t, d.Apply(t.Context(), base))

	_, ok := d.lookupLocalDNS("router.home.arpa")
	require.False(t, ok)

	// Force Apply failure during firewall installation to trigger rollback.
	runner.fail = true

	next := d.Config()
	next.DNS.NDMSRecords = true
	next.DNS.Records = []model.DNSRecord{{Name: "draft.home.arpa", IP: "192.168.1.60"}}
	err := d.Apply(t.Context(), next)
	require.Error(t, err)
	runner.fail = false

	_, ok = d.lookupLocalDNS("router.home.arpa")
	require.False(t, ok, "rollback must not retain imported NDMS records from failed draft")
	_, ok = d.lookupLocalDNS("draft.home.arpa")
	require.False(t, ok, "rollback must not retain manual records from failed draft")
	ip, ok := d.lookupLocalDNS("manual.home.arpa")
	require.True(t, ok, "rollback must restore previous manual local DNS records")
	require.Equal(t, "192.168.1.50", ip.String())

	// Subsequent failed RCI read must not expose the rolled-back draft's polled records.
	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) {
		return nil, ndms.ReasonRead
	}
	st := d.NDMSLocalDNS(t.Context())
	require.Equal(t, "unavailable", st.State)
	require.Equal(t, ndms.ReasonRead, st.Reason)
	require.Empty(t, st.Records)
}

func TestNDMSDNSUnavailableAndUnsupportedStates(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	d.readNDMSDNS = nil
	st := d.NDMSLocalDNS(t.Context())
	require.Equal(t, "unsupported", st.State)
	require.Equal(t, ndms.ReasonPlatform, st.Reason)
	require.NotNil(t, st.Records)
	require.Empty(t, st.Records)

	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) {
		return nil, ndms.ReasonAccess
	}
	st = d.NDMSLocalDNS(t.Context())
	require.Equal(t, "unavailable", st.State)
	require.Equal(t, ndms.ReasonAccess, st.Reason)
	require.NotNil(t, st.Records)
	require.Empty(t, st.Records)
}

func TestRestrictedApplyProtectsNDMSRecordsToggle(t *testing.T) {
	for _, tc := range []struct {
		name          string
		before, after bool
		refused       bool
	}{
		{"enable", false, true, true},
		{"disable", true, false, true},
		{"keep disabled", false, false, false},
		{"keep enabled", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, after := &model.Config{}, &model.Config{}
			before.Defaults()
			after.Defaults()
			before.DNS.NDMSRecords, after.DNS.NDMSRecords = tc.before, tc.after
			err := CheckPanelAccess(RestrictPanelAccess(t.Context()), before, after)
			if tc.refused {
				require.ErrorIs(t, err, ErrPanelAccess)
			} else {
				require.NoError(t, err)
			}
			require.NoError(t, CheckPanelAccess(t.Context(), before, after))
		})
	}
}

func startRecordingDNSUpstream(t *testing.T, onQuery ...func(string)) (string, func() []string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	var mu sync.Mutex
	var queries []string
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			var qname string
			if len(r.Question) > 0 {
				qname = dns.CanonicalName(r.Question[0].Name)
				mu.Lock()
				queries = append(queries, qname)
				mu.Unlock()
			}
			for _, fn := range onQuery {
				fn(qname)
			}
			resp := new(dns.Msg)
			resp.SetReply(r)
			if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
				rr, err := dns.NewRR(r.Question[0].Name + " 60 IN A 203.0.113.55")
				if err == nil {
					resp.Answer = append(resp.Answer, rr)
				}
			}
			_ = w.WriteMsg(resp)
		}),
	}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := make([]string, len(queries))
		copy(out, queries)
		return out
	}
}

func TestNDMSDNSWatchdogInvalidatesQueuedDomainRefresh(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)

	blockerStarted := make(chan struct{})
	releaseBlocker := make(chan struct{})
	var blockerOnce sync.Once
	upstreamAddr, queries := startRecordingDNSUpstream(t, func(name string) {
		if name == "blocker.example.com." {
			blockerOnce.Do(func() { close(blockerStarted) })
			<-releaseBlocker
		}
	})
	var currentHosts atomic.Value
	currentHosts.Store([]ndms.DNSHost{})
	d.readNDMS = func(context.Context) (ndmsSnapshot, string) { return ndmsSnapshot{}, "" }
	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) {
		return currentHosts.Load().([]ndms.DNSHost), ""
	}

	cfg := quietConfig(t)
	cfg.DNS.Upstreams = []string{"udp://" + upstreamAddr}
	cfg.DNS.Fallback = "127.0.0.1:1"
	cfg.DNS.NDMSRecords = true
	cfg.Groups = []model.Group{{Name: "work", Target: model.TargetDirect, Entries: []string{"example.com"}}}
	require.NoError(t, d.Apply(t.Context(), cfg))

	// Hold 3 of 4 domainSlots so blocker.example.com takes the last slot while
	// nas.example.com is already past prepareDomainRefreshNamesWithLocal and waiting.
	held := cap(d.domainSlots) - 1
	for range held {
		d.domainSlots <- struct{}{}
	}
	done := make(chan error, 1)
	go func() {
		_, err := d.RefreshDomains(t.Context(), []string{"blocker.example.com", "nas.example.com"}, false)
		done <- err
	}()
	<-blockerStarted

	// Watchdog imports nas.example.com as a local NDMS record and advances domainGeneration.
	currentHosts.Store([]ndms.DNSHost{{Domain: "nas.example.com", Address: "192.168.1.10"}})
	d.watch(t.Context())

	// Release the in-flight blocker query and the pre-held slots.
	close(releaseBlocker)
	for range held {
		<-d.domainSlots
	}
	err := <-done
	require.Error(t, err, "queued refresh must be canceled when watchdog updates local DNS")
	require.Contains(t, queries(), "blocker.example.com.")
	require.NotContains(t, queries(), "nas.example.com.", "newly imported local NDMS domain must not be queried upstream")
}

func TestNDMSDNSRejectedApplyDoesNotLeakSnapshot(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)

	d.readNDMS = func(context.Context) (ndmsSnapshot, string) { return ndmsSnapshot{}, "" }
	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) {
		return []ndms.DNSHost{{Domain: "leaked.home.arpa", Address: "192.168.1.77"}}, ""
	}

	base := quietConfig(t)
	base.DNS.NDMSRecords = false
	require.NoError(t, d.Apply(t.Context(), base))

	// Fail Apply early during topology preflight (before dependency publication).
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{}, errors.New("simulated topology failure")
	}
	draft := d.Config()
	draft.DNS.NDMSRecords = true
	require.Error(t, d.Apply(t.Context(), draft))

	// Switch reader to fail and verify the rejected Apply's poll was NOT persisted.
	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) {
		return nil, ndms.ReasonRead
	}
	st := d.NDMSLocalDNS(t.Context())
	require.Equal(t, "unavailable", st.State)
	require.Equal(t, ndms.ReasonRead, st.Reason)
	require.Empty(t, st.Records)

	// Even if a subsequent Apply enables NDMSRecords while RCI is down, it must report
	// unavailable (empty), NOT stale with the rejected Apply's snapshot.
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{}, nil
	}
	draft2 := d.Config()
	draft2.DNS.NDMSRecords = true
	require.NoError(t, d.Apply(t.Context(), draft2))
	st = d.NDMSLocalDNS(t.Context())
	require.Equal(t, "unavailable", st.State)
	require.Equal(t, ndms.ReasonRead, st.Reason)
	require.Empty(t, st.Records)
}

func TestNDMSDNSStaleWatchdogDoesNotOverwriteNewerApply(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)

	d.readNDMS = func(context.Context) (ndmsSnapshot, string) { return ndmsSnapshot{}, "" }
	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) {
		return []ndms.DNSHost{{Domain: "initial.home.arpa", Address: "192.168.1.1"}}, ""
	}

	base := quietConfig(t)
	base.DNS.NDMSRecords = true
	require.NoError(t, d.Apply(t.Context(), base))

	// Stall a watchdog poll in flight.
	inWatchPoll := make(chan struct{})
	releaseWatchPoll := make(chan struct{})
	var watchPollOnce sync.Once
	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) {
		var isWatch bool
		watchPollOnce.Do(func() { isWatch = true })
		if isWatch {
			close(inWatchPoll)
			<-releaseWatchPoll
			return nil, ndms.ReasonRead
		}
		return []ndms.DNSHost{{Domain: "newer.home.arpa", Address: "192.168.1.99"}}, ""
	}

	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		d.watch(t.Context())
	}()
	<-inWatchPoll

	// While watchdog is stalled, Apply disables then re-enables NDMSRecords with newer hosts.
	off := d.Config()
	off.DNS.NDMSRecords = false
	require.NoError(t, d.Apply(t.Context(), off))

	on := d.Config()
	on.DNS.NDMSRecords = true
	require.NoError(t, d.Apply(t.Context(), on))

	// Release the stale watchdog poll (which returns ReasonRead).
	close(releaseWatchPoll)
	<-watchDone

	st := d.NDMSLocalDNS(t.Context())
	require.Equal(t, "ready", st.State, "stale watchdog failure must not mark newer Apply stale")
	require.Empty(t, st.Reason)
	require.Equal(t, []model.DNSRecord{{Name: "newer.home.arpa", IP: "192.168.1.99"}}, st.Records)
	ip, ok := d.lookupLocalDNS("newer.home.arpa")
	require.True(t, ok)
	require.Equal(t, "192.168.1.99", ip.String())
}

func TestNDMSDNSManagementOnlyStartupPublishesLocalDNS(t *testing.T) {
	holdMemoryLimit(t)
	upstreamAddr, queries := startRecordingDNSUpstream(t)

	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)

	d.readNDMS = func(context.Context) (ndmsSnapshot, string) { return ndmsSnapshot{}, "" }
	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) {
		return []ndms.DNSHost{{Domain: "router.example.com", Address: "192.168.1.1"}}, ""
	}

	cfg := quietConfig(t)
	cfg.DNS.Upstreams = []string{"udp://" + upstreamAddr}
	cfg.DNS.Fallback = "127.0.0.1:1"
	cfg.DNS.NDMSRecords = true
	cfg.Groups = []model.Group{{Name: "work", Target: model.TargetDirect, Entries: []string{"example.com"}}}

	d.mu.Lock()
	hosts, reason := d.pollNDMSDNS(t.Context())
	d.ndmsDNS.observe(hosts, reason)
	_, err := d.startManagementOnlyLocked(t.Context(), cfg, false, time.Now(), errors.New("startup blocked"))
	d.mu.Unlock()
	require.NoError(t, err)

	// Without calling watch(), imported NDMS names must already be excluded from RefreshDomains preview.
	st, err := d.RefreshDomains(t.Context(), []string{"router.example.com", "remote.example.com"}, true)
	require.NoError(t, err)
	require.NotContains(t, queries(), "router.example.com.", "management-only startup must exclude imported NDMS records from upstream")
	require.Contains(t, queries(), "remote.example.com.")
	var names []string
	for _, r := range st.Records {
		names = append(names, r.Name)
	}
	require.NotContains(t, names, "router.example.com")
	require.Contains(t, names, "remote.example.com")
}

func TestRestrictedApplyRejectsFakeIPToggleChangingNDMSRecords(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)

	hosts := []ndms.DNSHost{
		{Domain: "lan.home.arpa", Address: "192.168.1.10"},
		{Domain: "pool.home.arpa", Address: "198.18.0.42"},
	}
	d.readNDMS = func(context.Context) (ndmsSnapshot, string) { return ndmsSnapshot{}, "" }
	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) { return hosts, "" }

	// 1. FakeIP OFF -> ON: pool.home.arpa is served as 198.18.0.42.
	base := quietConfig(t)
	base.DNS.NDMSRecords = true
	base.DNS.Upstreams = []string{"udp://127.0.0.1:1"}
	base.DNS.Fallback = "127.0.0.1:1"
	base.Groups = []model.Group{{Name: "Work", Target: model.TargetDirect, FakeIP: false, Entries: []string{"work.example"}}}
	require.NoError(t, d.Apply(t.Context(), base))

	d.mu.Lock()
	addr := d.dns.Addr()
	d.mu.Unlock()

	r := exchangeA(t, addr, "pool.home.arpa")
	require.Len(t, r.Answer, 1)
	require.Equal(t, "198.18.0.42", r.Answer[0].(*dns.A).A.String())

	// Restricted Apply enabling FakeIP alters effective imported records: must be rejected.
	enableFakeIP := d.Config()
	enableFakeIP.Intercept.Mode = model.InterceptTProxy
	enableFakeIP.Groups[0].FakeIP = true
	err := d.Apply(RestrictPanelAccess(t.Context()), enableFakeIP)
	require.ErrorIs(t, err, ErrPanelAccess)

	// Served DNS answer must remain unchanged after rejection.
	r = exchangeA(t, addr, "pool.home.arpa")
	require.Len(t, r.Answer, 1)
	require.Equal(t, "198.18.0.42", r.Answer[0].(*dns.A).A.String())

	// 2. FakeIP ON -> OFF: simulate active FakeIP config with pool.home.arpa filtered out.
	d.mu.Lock()
	onCfg := d.cfg
	onCopy := *onCfg
	onCopy.Intercept.Mode = model.InterceptTProxy
	onCopy.Groups = []model.Group{{Name: "Work", Target: model.TargetDirect, FakeIP: true, Entries: []string{"work.example"}}}
	d.cfg = &onCopy
	d.rebuildLocalDNSLocked()
	d.live.Store(d.cfg)
	d.mu.Unlock()

	require.Equal(t, dns.RcodeServerFailure, exchangeA(t, addr, "pool.home.arpa").Rcode)
	r = exchangeA(t, addr, "lan.home.arpa")
	require.Len(t, r.Answer, 1)
	require.Equal(t, "192.168.1.10", r.Answer[0].(*dns.A).A.String())

	// Restricted Apply disabling FakeIP would re-expose pool.home.arpa: must be rejected.
	disableFakeIP := d.Config()
	disableFakeIP.Intercept.Mode = model.InterceptRedirect
	disableFakeIP.Groups[0].FakeIP = false
	err = d.Apply(RestrictPanelAccess(t.Context()), disableFakeIP)
	require.ErrorIs(t, err, ErrPanelAccess)
	require.Equal(t, dns.RcodeServerFailure, exchangeA(t, addr, "pool.home.arpa").Rcode, "rejected FakeIP disable must not re-expose pool.home.arpa")
}

func TestNDMSDNSConcurrentPreviewsCoalesced(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return []ndms.DNSHost{{Domain: "router.home.arpa", Address: "192.168.1.1"}}, ""
	}

	const n = 5
	results := make([]NDMSDNSStatus, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := range n {
		go func(idx int) {
			defer wg.Done()
			results[idx] = d.NDMSLocalDNS(t.Context())
		}(i)
	}
	<-started
	require.Eventually(t, func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.ndmsDNSPreview != nil && d.ndmsDNSPreview.waiters == n
	}, 2*time.Second, time.Millisecond)
	close(release)
	wg.Wait()

	require.Equal(t, int32(1), calls.Load(), "concurrent previews must coalesce into one RCI call")
	for i, st := range results {
		require.Equal(t, "ready", st.State, "caller %d", i)
		require.Equal(t, []model.DNSRecord{{Name: "router.home.arpa", IP: "192.168.1.1"}}, st.Records, "caller %d", i)
	}
}

func TestRestrictedApplyUnauthorizedNDMSRecordsSkipsRCIPoll(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)

	var polls atomic.Int32
	d.readNDMS = func(context.Context) (ndmsSnapshot, string) { return ndmsSnapshot{}, "" }
	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) {
		polls.Add(1)
		return []ndms.DNSHost{{Domain: "router.home.arpa", Address: "192.168.1.1"}}, ""
	}

	base := quietConfig(t)
	base.DNS.NDMSRecords = false
	require.NoError(t, d.Apply(t.Context(), base))

	draft := d.Config()
	draft.DNS.NDMSRecords = true
	err := d.Apply(RestrictPanelAccess(t.Context()), draft)
	require.ErrorIs(t, err, ErrPanelAccess)
	require.Equal(t, int32(0), polls.Load(), "unauthorized restricted Apply must not trigger an RCI poll")
}

func TestNDMSDNSStaleApplyDoesNotOverwriteNewerWatchdog(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)

	d.readNDMS = func(context.Context) (ndmsSnapshot, string) { return ndmsSnapshot{}, "" }
	// Initial Apply enables NDMSRecords while RCI is temporarily unavailable so
	// ndmsDNS.loaded remains false and the next Apply triggers an RCI poll.
	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) {
		return nil, ndms.ReasonRead
	}
	base := quietConfig(t)
	base.DNS.NDMSRecords = true
	require.NoError(t, d.Apply(t.Context(), base))
	require.Equal(t, "unavailable", d.NDMSLocalDNS(t.Context()).State)

	// Stall Apply's RCI poll while watchdog completes a fresher poll.
	applyPollStarted := make(chan struct{})
	releaseApplyPoll := make(chan struct{})
	var call atomic.Int32
	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) {
		if call.Add(1) == 1 {
			close(applyPollStarted)
			<-releaseApplyPoll
			return []ndms.DNSHost{{Domain: "stale.home.arpa", Address: "192.168.1.2"}}, ndms.ReasonRead
		}
		return []ndms.DNSHost{{Domain: "fresh.home.arpa", Address: "192.168.1.99"}}, ""
	}

	applyDone := make(chan error, 1)
	draft := d.Config()
	draft.DNS.Records = []model.DNSRecord{{Name: "manual.home.arpa", IP: "192.168.1.50"}}
	go func() {
		applyDone <- d.Apply(t.Context(), draft)
	}()
	<-applyPollStarted

	// Watchdog runs while Apply is stalled and loads fresh records.
	d.watch(t.Context())
	st := d.NDMSLocalDNS(t.Context())
	require.Equal(t, "ready", st.State)
	require.Equal(t, []model.DNSRecord{{Name: "fresh.home.arpa", IP: "192.168.1.99"}}, st.Records)

	// Release Apply's stale poll and wait for Apply to finish.
	close(releaseApplyPoll)
	require.NoError(t, <-applyDone)

	// Fresher watchdog snapshot and ready status must be preserved alongside the applied manual record.
	st = d.NDMSLocalDNS(t.Context())
	require.Equal(t, "ready", st.State)
	require.Empty(t, st.Reason)
	require.Equal(t, []model.DNSRecord{{Name: "fresh.home.arpa", IP: "192.168.1.99"}}, st.Records)

	ip, ok := d.lookupLocalDNS("fresh.home.arpa")
	require.True(t, ok)
	require.Equal(t, "192.168.1.99", ip.String())
	_, ok = d.lookupLocalDNS("stale.home.arpa")
	require.False(t, ok)
	ip, ok = d.lookupLocalDNS("manual.home.arpa")
	require.True(t, ok)
	require.Equal(t, "192.168.1.50", ip.String())
}

func TestNDMSDNSUnchangedWatchdogPreservesLocalDNSPointer(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)

	hosts := []ndms.DNSHost{{Domain: "router.home.arpa", Address: "192.168.1.1"}}
	d.readNDMS = func(context.Context) (ndmsSnapshot, string) { return ndmsSnapshot{}, "" }
	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) { return hosts, "" }

	cfg := quietConfig(t)
	cfg.DNS.NDMSRecords = true
	require.NoError(t, d.Apply(t.Context(), cfg))

	before := d.localDNS.Load()
	require.NotNil(t, before)

	// An unchanged watchdog poll must keep the same LocalDNS pointer so
	// domainIndexFor and writeDNSLocked fast paths stay warm.
	d.watch(t.Context())
	require.Same(t, before, d.localDNS.Load())

	// When the effective imported set changes, a new pointer is published.
	hosts = []ndms.DNSHost{{Domain: "router.home.arpa", Address: "192.168.1.2"}}
	d.watch(t.Context())
	require.NotSame(t, before, d.localDNS.Load())
	ip, ok := d.lookupLocalDNS("router.home.arpa")
	require.True(t, ok)
	require.Equal(t, "192.168.1.2", ip.String())
}

func TestNDMSDNSDisableClearsCachedSnapshot(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)

	var failPoll atomic.Bool
	d.readNDMS = func(context.Context) (ndmsSnapshot, string) { return ndmsSnapshot{}, "" }
	d.readNDMSDNS = func(context.Context) ([]ndms.DNSHost, string) {
		if failPoll.Load() {
			return nil, ndms.ReasonRead
		}
		return []ndms.DNSHost{{Domain: "old.home.arpa", Address: "192.168.1.40"}}, ""
	}

	cfg := quietConfig(t)
	cfg.DNS.NDMSRecords = true
	require.NoError(t, d.Apply(t.Context(), cfg))
	require.Equal(t, "ready", d.NDMSLocalDNS(t.Context()).State)

	// Disabling import clears the cached snapshot.
	off := d.Config()
	off.DNS.NDMSRecords = false
	require.NoError(t, d.Apply(t.Context(), off))

	// Re-enabling later while RCI is unreachable must report unavailable, not stale old hosts.
	failPoll.Store(true)
	onAgain := d.Config()
	onAgain.DNS.NDMSRecords = true
	require.NoError(t, d.Apply(t.Context(), onAgain))

	st := d.NDMSLocalDNS(t.Context())
	require.Equal(t, "unavailable", st.State)
	require.Equal(t, ndms.ReasonRead, st.Reason)
	require.Empty(t, st.Records)
	_, ok := d.lookupLocalDNS("old.home.arpa")
	require.False(t, ok)
}
