package daemon

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/require"
)

func TestDNSRecordEditsReopenOnlyTheListener(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	d.mu.Lock()
	defer d.mu.Unlock()
	defer d.closeDNSLocked()
	d.dnsAdmission.Resume()
	apply := func(records []model.DNSRecord) *model.Config {
		t.Helper()
		cfg := &model.Config{DNS: model.DNS{Listen: "127.0.0.1:0", Records: records}}
		d.cfg = cfg
		d.rebuildLocalDNSLocked()
		require.NoError(t, d.reconcileProtectedDNSLocked(cfg, 0, netfilter.Plan{}, false, false, startupTiming{}))
		return cfg
	}
	lookup := func(name string) *dns.Msg {
		t.Helper()
		r, _, err := new(dns.Client).Exchange(new(dns.Msg).SetQuestion(name, dns.TypeA), d.dns.Addr())
		require.NoError(t, err)
		return r
	}

	before := apply(nil)
	first := d.dns
	apply([]model.DNSRecord{})
	require.Same(t, first, d.dns, "an empty list is not a change")

	after := apply([]model.DNSRecord{{Name: "*.home.arpa", IP: "192.168.1.10"}})
	require.NotSame(t, first, d.dns)
	r := lookup("nas.home.arpa.")
	require.Len(t, r.Answer, 1)
	require.Equal(t, "192.168.1.10", r.Answer[0].(*dns.A).A.String())
	require.False(t, probeDNSPolicyChanged(before, after), "records do not affect connection probes")
	require.Equal(t, "DNS changed", configChanges(before, after), "the journal must not name private hosts")

	apply(nil)
	require.Equal(t, dns.RcodeServerFailure, lookup("nas.home.arpa.").Rcode, "a removed record must stop answering")
}

func TestDNSRecordsStayOutOfDomainRouting(t *testing.T) {
	cfg := &model.Config{
		DNS: model.DNS{Records: []model.DNSRecord{{Name: "example.com", IP: "192.168.1.10"}, {Name: "*.lab.example.com", IP: "192.168.1.11"}}},
		Groups: []model.Group{{Name: "work", Target: model.TargetDirect,
			Entries: []string{"example.com", "app.lab.example.com", "remote.test"}}},
	}
	cfg.Defaults()
	d := New(Options{RuleSetDir: t.TempDir()})
	d.cfg = cfg
	d.live.Store(cfg)
	for _, name := range []string{"example.com", "app.lab.example.com", "www.example.com", "remote.test"} {
		d.domains.Observe(name, dnsAnswer(name, 300, "203.0.113.7"), "observed")
	}
	var routed []string
	for _, r := range d.domainRecords() {
		routed = append(routed, r.Name)
	}
	require.ElementsMatch(t, []string{"www.example.com", "remote.test"}, routed, "stale upstream answers of local names must stop routing")
	require.ElementsMatch(t, []string{"www.example.com", "remote.test"},
		refreshDomainNames(cfg, d.domains.Snapshot(nil), time.Now()), "local names must not be resolved upstream")
	for _, preview := range []bool{false, true} {
		clean, err := prepareDomainRefreshNames(cfg, cfg.Groups[0].Entries, preview)
		require.NoError(t, err)
		require.Equal(t, []string{"remote.test"}, clean)
	}
}

// The first published sets must already follow the new records: the engine
// starts from them, and nothing rewrites them until the next scheduler pass.
func TestApplyPublishesDomainSetsForNewDNSRecords(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	base := quietConfig(t)
	base.Groups = []model.Group{{Name: "work", Target: model.TargetDirect, Entries: []string{"example.com"}}}
	require.NoError(t, d.Apply(t.Context(), base))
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

	next := d.Config()
	next.DNS.Records = []model.DNSRecord{{Name: "nas.example.com", IP: "192.168.1.10"}}
	require.NoError(t, d.Apply(t.Context(), next))
	require.NotContains(t, published(), "203.0.113.7", "adding a record kept the upstream address routed")
	require.Contains(t, published(), "203.0.113.8")

	next = d.Config()
	next.DNS.Records = nil
	require.NoError(t, d.Apply(t.Context(), next))
	require.Contains(t, published(), "203.0.113.7", "removing a record did not restore the cached route")
}

func TestRestrictedApplyProtectsDNSRecords(t *testing.T) {
	nas := model.DNSRecord{Name: "nas.home.arpa", IP: "192.168.1.10"}
	moved := model.DNSRecord{Name: "nas.home.arpa", IP: "192.168.1.66"}
	for _, tc := range []struct {
		name          string
		before, after []model.DNSRecord
		refused       bool
	}{
		{"add", nil, []model.DNSRecord{nas}, true},
		{"replace address", []model.DNSRecord{nas}, []model.DNSRecord{moved}, true},
		{"replace name", []model.DNSRecord{nas}, []model.DNSRecord{{Name: "*.home.arpa", IP: nas.IP}}, true},
		{"remove", []model.DNSRecord{nas}, nil, true},
		{"unchanged", []model.DNSRecord{nas}, []model.DNSRecord{nas}, false},
		{"nil to empty", nil, []model.DNSRecord{}, false},
		{"empty to nil", []model.DNSRecord{}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, after := &model.Config{}, &model.Config{}
			before.Defaults()
			after.Defaults()
			before.DNS.Records, after.DNS.Records = tc.before, tc.after
			after.DNS.FirefoxCanary = true // an unrelated edit stays available
			err := CheckPanelAccess(RestrictPanelAccess(t.Context()), before, after)
			if tc.refused {
				require.ErrorIs(t, err, ErrPanelAccess)
			} else {
				require.NoError(t, err)
			}
			require.NoError(t, CheckPanelAccess(t.Context(), before, after), "Apply with management credentials denied")
		})
	}
}
