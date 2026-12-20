package daemon

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

func TestJournalRouteOutcomeRegression(t *testing.T) {
	const primary, selector, bound = "primary", "synthetic-selector", "direct-source-synthetic"
	const groupMatch = "rule_set=synthetic-class && rule_set=group-0"
	const noMatch = "no rule matched \u2014 direct"
	client := netip.MustParseAddr("192.0.2.10")
	ip := netip.MustParseAddr("::ffff:203.0.113.8")
	other := netip.MustParseAddr("198.51.100.2")
	activeGroup := model.Group{Name: "Admitted group", Target: primary, Entries: []string{"picked.example"}}
	dnsMatch := "rule_set=synthetic-class && rule_set=" + compile.DomainTag(activeGroup)
	live := &model.Config{
		Connections: []model.Connection{{ID: primary, Name: "Candidate tunnel"}},
		Groups:      []model.Group{{Name: "Candidate group", Target: primary, Entries: []string{"picked.example"}}},
	}
	active := &model.Config{
		Connections: []model.Connection{{ID: primary, Name: "Admitted tunnel"}},
		Groups:      []model.Group{activeGroup},
	}
	withConfig := &routeMetadata{
		cfg: active, directLeaves: map[string]bool{bound: true}, heads: map[string]string{selector: primary},
		classBases: map[string]string{"synthetic-class": "clients-split"},
	}
	for _, tt := range []struct {
		name        string
		meta        *routeMetadata
		destination M.Socksaddr
		addresses   []netip.Addr
		selection   stats.RouteSelection
		raw         string
		wantHost    string
		wantIP      string
		wantExit    string
		wantRule    string
	}{
		{
			name: "literal_leaf_without_metadata", destination: M.SocksaddrFrom(ip, 443),
			addresses: []netip.Addr{other},
			selection: stats.RouteSelection{Routed: bound, Member: bound, Leaf: bound},
			wantHost:  "203.0.113.8", wantIP: "203.0.113.8", wantExit: bound, wantRule: noMatch,
		},
		{
			name: "unresolved_selector_with_live_config",
			meta: &routeMetadata{
				heads: withConfig.heads, classBases: withConfig.classBases,
			},
			destination: M.Socksaddr{Fqdn: "SERVICE.example.", Port: 443},
			addresses:   []netip.Addr{ip, other},
			selection:   stats.RouteSelection{Routed: selector, Member: selector, Leaf: selector},
			raw:         groupMatch, wantHost: "service.example", wantIP: "203.0.113.8", wantExit: primary,
			wantRule: "device: group \u00abCandidate group\u00bb",
		},
		{
			name: "healthy_nested_selector_without_an_ip", meta: withConfig,
			destination: M.Socksaddr{Fqdn: "SERVICE.example.", Port: 443},
			selection:   stats.RouteSelection{Routed: selector, Member: primary, Leaf: "nested-leaf"},
			raw:         groupMatch, wantHost: "service.example", wantExit: "nested-leaf",
			wantRule: "device: group \u00abAdmitted group\u00bb",
		},
		{
			name: "bound_direct_fallback_with_dns_evidence", meta: withConfig,
			destination: M.Socksaddr{Fqdn: "SERVICE.example.", Port: 443},
			addresses:   []netip.Addr{ip, other},
			selection:   stats.RouteSelection{Routed: selector, Member: "direct", Leaf: bound},
			raw:         dnsMatch, wantHost: "service.example", wantIP: "203.0.113.8", wantExit: "direct",
			wantRule: "device: DNS IP fallback: group \u00abAdmitted group\u00bb" +
				" \u00b7 fallback: \u00abAdmitted tunnel\u00bb is unavailable \u00b7 DNS: picked.example",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := &Daemon{journals: journal.Set{journal.Routes: journal.New(journal.Options{})}}
			d.live.Store(live)
			d.apply.activeRouteMetadata.Store(tt.meta)
			d.journalClients.Store(&clientSnapshot{
				observedUntil: time.Now().Add(time.Hour),
				owners:        map[netip.Addr]clientIdentity{client: {manual: "Synthetic client"}},
			})
			if tt.raw == dnsMatch {
				at := time.Unix(1000, 0)
				d.domains = domaincache.New(func() time.Time { return at })
				d.domains.Observe("picked.example", &dns.Msg{Answer: []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: "picked.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(203, 0, 113, 8),
				}}}, "device")
			}
			var rule adapter.Rule
			if tt.raw != "" {
				rule = routeRuleText{text: tt.raw}
			}
			got := d.onRoute(adapter.InboundContext{
				Source: M.SocksaddrFrom(client, 5150), Network: "tcp",
				Destination: tt.destination, DestinationAddresses: tt.addresses,
			}, rule, tt.selection)
			if got != tt.wantExit {
				t.Errorf("accounting exit = %q, want %q", got, tt.wantExit)
			}
			entries := d.Journal(journal.Routes).Find(journal.Query{}, nil).Entries
			if len(entries) != 1 {
				t.Fatalf("journal entries = %d, want 1", len(entries))
			}
			e := entries[0]
			if e.Outbound != tt.wantExit || e.Rule != tt.wantRule || e.RuleRaw != tt.raw {
				t.Errorf("journal exit/rule/raw = %q / %q / %q, want %q / %q / %q",
					e.Outbound, e.Rule, e.RuleRaw, tt.wantExit, tt.wantRule, tt.raw)
			}
			if e.DestinationPort != 443 || e.Host != tt.wantHost || e.IP != tt.wantIP ||
				e.Client != "192.0.2.10:5150" || e.ClientName != "Synthetic client" || e.Network != "tcp" {
				t.Errorf("journal endpoint data = %+v, want %s/%s:443 from Synthetic client at 192.0.2.10:5150 over tcp",
					e, tt.wantHost, tt.wantIP)
			}
		})
	}

	t.Run("consistent_generation_without_daemon_lock", func(t *testing.T) {
		d := &Daemon{journals: journal.Set{journal.Routes: journal.New(journal.Options{})}}
		previous := &routeMetadata{cfg: active, directLeaves: map[string]bool{bound: true}}
		candidate := &routeMetadata{cfg: live}
		record := func() {
			d.onRoute(adapter.InboundContext{Domain: "flow.example"}, routeRuleText{text: "rule_set=group-0"},
				stats.RouteSelection{Routed: bound, Member: bound, Leaf: bound})
		}
		d.apply.activeRouteMetadata.Store(previous)
		record()
		const count = 32
		start, done := make(chan struct{}), make(chan struct{})
		d.mu.Lock()
		go func() {
			defer close(done)
			<-start
			for range count {
				record()
			}
		}()
		close(start)
		for range count {
			d.apply.activeRouteMetadata.Store(candidate)
			d.apply.activeRouteMetadata.Store(previous)
		}
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		select {
		case <-done:
			d.mu.Unlock()
		case <-timer.C:
			d.mu.Unlock()
			select {
			case <-done:
				t.Fatal("routing callback blocked while the daemon lock was held")
			case <-time.After(5 * time.Second):
				t.Fatal("routing callback did not finish even after releasing the daemon lock")
			}
		}
		d.apply.activeRouteMetadata.Store(candidate)
		record()
		entries := d.Journal(journal.Routes).Find(journal.Query{}, nil).Entries
		if len(entries) != count+2 {
			t.Fatalf("journal entries = %d, want %d", len(entries), count+2)
		}
		if entries[0].Outbound != bound || entries[len(entries)-1].Outbound != "direct" {
			t.Fatalf("newest and oldest exits = %q, %q, want %q, direct",
				entries[0].Outbound, entries[len(entries)-1].Outbound, bound)
		}
		for _, e := range entries {
			if !(e.Outbound == "direct" && e.Rule == "group \u00abAdmitted group\u00bb" ||
				e.Outbound == bound && e.Rule == "group \u00abCandidate group\u00bb") {
				t.Fatalf("exit %q and explanation %q did not come from a single published generation", e.Outbound, e.Rule)
			}
		}
	})
}
