package daemon

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigChangesLANConsentAndWANExclusions(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	before := &model.Config{LAN: model.LAN{
		WAN: "private-old-wan", AdditionalWANs: []string{"private-old-backup"},
		ConfirmedLANs: map[string]string{"private-revoked": a, "private-replaced": a, "private-unchanged": b},
	}}
	after := &model.Config{LAN: model.LAN{
		WAN: "private-new-wan", AdditionalWANs: []string{"private-new-backup"},
		StrictIngress: true, ConfirmedLANs: map[string]string{"private-added": a, "private-replaced": b, "private-unchanged": b},
	}}
	want := "primary WAN exclusion changed; additional WAN exclusions changed; strict ingress enabled; LAN confirmations: 1 granted, 1 changed, 1 revoked"
	require.Equal(t, want, configChanges(before, after), "audit summary")
	same := *after
	same.LAN = after.Clone().LAN
	require.Equal(t, "no changes", configChanges(after, &same), "unchanged consent and WAN exclusions")
	require.Equal(t, "first start; LAN confirmations: 1 granted, 0 changed, 0 revoked", configChanges(nil, &model.Config{LAN: model.LAN{
		ConfirmedLANs: map[string]string{"private-added": a},
	}}), "initial confirmation")
	require.Equal(t, "no changes", configChanges(&model.Config{}, &model.Config{LAN: model.LAN{
		ConfirmedLANs: map[string]string{}, AdditionalWANs: []string{},
	}}), "empty consent and WAN exclusions")
}

func TestConfigChangesSubscriptionOrder(t *testing.T) {
	before := &model.Config{}
	after := &model.Config{Subscriptions: []model.Subscription{}}
	require.Equal(t, "no changes", configChanges(before, after), "empty subscriptions")
	before.Subscriptions = []model.Subscription{{ManualBackups: []string{"a", "b"}}}
	after.Subscriptions = []model.Subscription{{ManualBackups: []string{"b", "a"}}}
	require.Equal(t, "subscriptions changed", configChanges(before, after), "reorder")
}

func TestConfigChangesFirewallBackend(t *testing.T) {
	for _, tc := range []struct {
		name, from, to, want string
	}{
		{"explicit default", "", "iptables", "no changes"},
		{"implicit default", "iptables", "", "no changes"},
		{"native migration", "", "nftables", "firewall backend: iptables → nftables"},
		{"legacy migration", "nftables", "", "firewall backend: nftables → iptables"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := &model.Config{Firewall: model.Firewall{Backend: tc.from}}
			next := &model.Config{Firewall: model.Firewall{Backend: tc.to}}
			assert.Equal(t, tc.want, configChanges(prev, next), "audit summary")
		})
	}
}

func TestConfigChangesJournalLevel(t *testing.T) {
	for _, tc := range []struct {
		name, from, to, want string
	}{
		{"explicit default", "", "info", "no changes"},
		{"implicit default", "info", "", "no changes"},
		{"changed threshold", "", "error", "journal file log level changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := &model.Config{System: model.System{LogLevel: tc.from}}
			next := &model.Config{System: model.System{LogLevel: tc.to}}
			assert.Equal(t, tc.want, configChanges(prev, next), "audit summary")
		})
	}
}

func TestConfigChangesInterceptionBypass(t *testing.T) {
	cfg := &model.Config{InterceptionBypass: []model.InterceptionBypass{{
		Name: "Directory", Enabled: true, Sources: []string{"192.168.7.10"},
		Destinations: []string{"203.0.113.8"}, Protocols: []string{"tcp"},
	}}}
	next := &model.Config{InterceptionBypass: cfg.Clone().InterceptionBypass}
	next.InterceptionBypass[0].Enabled = false
	require.Equal(t, "interception bypass changed", configChanges(cfg, next), "audit summary")
}

const journalSnapshotMAC = "02:00:00:00:00:ab"

func journalSnapshotFixture(ip netip.Addr, until time.Time) *Daemon {
	return &Daemon{
		deviceRuntime: deviceRuntime{
			neighbors:      devices.Neighbors{Unique: map[string]devices.ARPBinding{journalSnapshotMAC: {IP: ip}}},
			observedOwners: map[netip.Addr]string{ip: journalSnapshotMAC},
			observedUntil:  until,
			routerLabels:   map[string]string{journalSnapshotMAC: "Router label"},
			labelsUntil:    until,
			deviceNames: map[string]cachedDeviceName{
				journalSnapshotMAC: {name: devices.Name{Hostname: "local-name"}, ip: ip, expires: until},
			},
		},
	}
}

func TestJournalClientSnapshotPublication(t *testing.T) {
	const mac, otherMAC = journalSnapshotMAC, "02:00:00:00:00:cd"
	ip := netip.MustParseAddr("192.0.2.10")
	otherIP := netip.MustParseAddr("192.0.2.11")
	wall := time.Now()
	// An entry expired at publication can still be fresh to the reader's clock.
	publishAt := wall.Add(time.Hour)
	freshUntil := publishAt.Add(time.Minute)
	atLimit := strings.Repeat("\u00e9", 126) + "x"
	setClients := func(clients ...model.Client) func(*Daemon) {
		return func(d *Daemon) { d.live.Store(&model.Config{Clients: clients}) }
	}
	for _, tt := range []struct {
		name        string
		change      func(*Daemon)
		want        string
		wantNoOwner bool
	}{
		{name: "normalized_latest_manual", change: setClients(
			model.Client{MAC: mac, Name: "Earlier"},
			model.Client{MAC: "02-00-00-00-00-AB", Name: "Latest"},
		), want: "Latest"},
		{name: "manual_byte_limit", change: setClients(model.Client{MAC: mac, Name: atLimit}), want: atLimit},
		{name: "manual_over_byte_limit", change: setClients(model.Client{MAC: mac, Name: atLimit + "x"}), want: "Router label"},
		{name: "unsafe_manual_names", change: setClients(
			model.Client{MAC: mac, Name: "Safe"},
			model.Client{MAC: mac, Name: "\nUnsafe"},
			model.Client{MAC: mac, Name: "Unsafe\u202e"},
		), want: "Safe"},
		{name: "invalid_manual_mac", change: setClients(model.Client{MAC: "invalid", Name: "Ignored"}), want: "Router label"},
		{name: "empty_latest_manual", change: setClients(
			model.Client{MAC: mac, Name: "Earlier"},
			model.Client{MAC: mac, Name: ""},
		), want: "Router label"},
		{name: "expired_router_label", change: func(d *Daemon) {
			d.labelsUntil = wall.Add(-time.Minute)
		}, want: "local-name"},
		{name: "local_address_changed", change: func(d *Daemon) {
			delete(d.routerLabels, mac)
			d.deviceNames[mac] = cachedDeviceName{name: devices.Name{Hostname: "old-name"}, ip: otherIP, expires: freshUntil}
		}},
		{name: "local_expired_at_publication", change: func(d *Daemon) {
			delete(d.routerLabels, mac)
			d.deviceNames[mac] = cachedDeviceName{name: devices.Name{Hostname: "old-name"}, ip: ip, expires: publishAt.Add(-time.Minute)}
		}},
		{name: "local_at_deadline", change: func(d *Daemon) {
			delete(d.routerLabels, mac)
			d.deviceNames[mac] = cachedDeviceName{name: devices.Name{Hostname: "old-name"}, ip: ip, expires: publishAt}
		}},
		{name: "missing_local_name", change: func(d *Daemon) {
			delete(d.routerLabels, mac)
			delete(d.deviceNames, mac)
		}},
		{name: "unobserved_owner", change: func(d *Daemon) {
			delete(d.observedOwners, ip)
		}, wantNoOwner: true},
		{name: "changed_owner", change: func(d *Daemon) {
			d.observedOwners[ip] = otherMAC
		}, wantNoOwner: true},
		{name: "ambiguous_owner", change: func(d *Daemon) {
			d.neighbors.Unique[otherMAC] = devices.ARPBinding{IP: ip}
			d.observedOwners[ip] = ""
		}, wantNoOwner: true},
		{name: "alias_cannot_create_owner", change: func(d *Daemon) {
			d.neighbors.Unique[mac] = devices.ARPBinding{IP: otherIP}
			d.neighbors.Aliases = map[string][]devices.ARPBinding{mac: {{IP: ip}}}
		}, wantNoOwner: true},
		{name: "expired_observation", change: func(d *Daemon) {
			d.observedUntil = wall.Add(-time.Minute)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := journalSnapshotFixture(ip, freshUntil)
			tt.change(d)
			d.mu.Lock()
			d.publishClientsLocked(publishAt)
			d.mu.Unlock()
			assert.Equal(t, tt.want, d.clientName(ip), "journal name")
			if tt.wantNoOwner {
				_, exists := d.journalClients.Load().owners[ip]
				assert.False(t, exists, "published an owner for an ineligible address")
			}
		})
	}
}

func TestJournalClientSnapshotConcurrentReads(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.10")
	now := time.Now()
	d := journalSnapshotFixture(ip, now.Add(time.Hour))
	d.mu.Lock()
	d.publishClientsLocked(now)
	d.routerLabels[journalSnapshotMAC] = "Replacement"

	first := make(chan string, 1)
	start := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		first <- d.clientName(ip)
		<-start
		for range 128 {
			if got := d.clientName(ip); got != "Router label" && got != "Replacement" {
				assert.Failf(t, "unexpected journal read", "journal read returned an unpublished name %q", got)
				return
			}
		}
	}()
	select {
	case got := <-first:
		assert.Equal(t, "Router label", got, "editing the source changed the published name")
	case <-time.After(5 * time.Second):
		assert.Fail(t, "journal read blocked while the publisher held the daemon lock")
	}
	d.mu.Unlock()
	close(start)
	for i := range 128 {
		d.mu.Lock()
		if i%2 == 0 {
			d.routerLabels[journalSnapshotMAC] = "Router label"
		} else {
			d.routerLabels[journalSnapshotMAC] = "Replacement"
		}
		d.publishClientsLocked(now)
		d.mu.Unlock()
	}
	<-done
	assert.Equal(t, "Replacement", d.clientName(ip), "latest publication name")
}

func TestJournalLANConsentRegression(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, tt := range []struct {
		name   string
		before *model.Config
		after  model.LAN
		want   string
	}{
		{
			name: "additional_wan_reorder_only",
			before: &model.Config{LAN: model.LAN{
				WAN: "synthetic-wan", StrictIngress: true, AdditionalWANs: []string{"synthetic-a", "synthetic-b"},
			}},
			after: model.LAN{
				WAN: "synthetic-wan", StrictIngress: true, AdditionalWANs: []string{"synthetic-b", "synthetic-a"},
			},
			want: "additional WAN exclusions changed",
		},
		{
			name: "grant_and_rotation_do_not_count_unchanged_confirmation",
			before: &model.Config{LAN: model.LAN{ConfirmedLANs: map[string]string{
				"synthetic-rotated": a, "synthetic-kept": b, "synthetic-also-kept": a,
			}}},
			after: model.LAN{ConfirmedLANs: map[string]string{
				"synthetic-rotated": b, "synthetic-kept": b, "synthetic-also-kept": a, "synthetic-granted": a,
			}},
			want: "LAN confirmations: 1 granted, 1 changed, 0 revoked",
		},
		{
			name: "same_digest_new_interface",
			before: &model.Config{LAN: model.LAN{ConfirmedLANs: map[string]string{
				"synthetic-old-interface": a,
			}}},
			after: model.LAN{ConfirmedLANs: map[string]string{"synthetic-new-interface": a}},
			want:  "LAN confirmations: 1 granted, 0 changed, 1 revoked",
		},
		{
			name: "ordered_reset_to_empty",
			before: &model.Config{LAN: model.LAN{
				WAN: "synthetic-wan", AdditionalWANs: []string{"synthetic-backup"}, StrictIngress: true,
				ConfirmedLANs: map[string]string{"synthetic-one": a, "synthetic-two": b},
			}},
			want: "primary WAN exclusion changed; additional WAN exclusions changed; strict ingress disabled; " +
				"LAN confirmations: 0 granted, 0 changed, 2 revoked",
		},
		{
			name: "first_start_with_consent",
			after: model.LAN{
				WAN: "synthetic-wan", StrictIngress: true,
				ConfirmedLANs: map[string]string{"synthetic-one": a, "synthetic-two": a},
			},
			want: "first start; primary WAN exclusion changed; strict ingress enabled; " +
				"LAN confirmations: 2 granted, 0 changed, 0 revoked",
		},
		{
			name: "identical_values_and_nil_empty_equivalence",
			before: &model.Config{LAN: model.LAN{
				WAN: "synthetic-wan", AdditionalWANs: []string{"synthetic-backup"}, StrictIngress: true,
			}},
			after: model.LAN{
				WAN: "synthetic-wan", AdditionalWANs: []string{"synthetic-backup"}, StrictIngress: true,
				ConfirmedLANs: map[string]string{},
			},
			want: "no changes",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Exact equality pins the order and excludes interface names and fingerprints.
			assert.Equal(t, tt.want, configChanges(tt.before, &model.Config{LAN: tt.after}), "audit summary")
		})
	}
}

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
			assert.Equal(t, tt.wantExit, got, "accounting exit")
			entries := d.Journal(journal.Routes).Find(journal.Query{}, nil).Entries
			require.Len(t, entries, 1, "journal entries")
			e := entries[0]
			assert.Equal(t, tt.wantExit, e.Outbound, "journal exit")
			assert.Equal(t, tt.wantRule, e.Rule, "journal rule")
			assert.Equal(t, tt.raw, e.RuleRaw, "journal raw rule")
			assert.Equal(t, uint16(443), e.DestinationPort, "journal endpoint data: %+v", e)
			assert.Equal(t, tt.wantHost, e.Host, "journal endpoint data: %+v", e)
			assert.Equal(t, tt.wantIP, e.IP, "journal endpoint data: %+v", e)
			assert.Equal(t, "192.0.2.10:5150", e.Client, "journal endpoint data: %+v", e)
			assert.Equal(t, "Synthetic client", e.ClientName, "journal endpoint data: %+v", e)
			assert.Equal(t, "tcp", e.Network, "journal endpoint data: %+v", e)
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
				require.Fail(t, "routing callback blocked while the daemon lock was held")
			case <-time.After(5 * time.Second):
				require.Fail(t, "routing callback did not finish even after releasing the daemon lock")
			}
		}
		d.apply.activeRouteMetadata.Store(candidate)
		record()
		entries := d.Journal(journal.Routes).Find(journal.Query{}, nil).Entries
		require.Len(t, entries, count+2, "journal entries")
		require.Equal(t, bound, entries[0].Outbound, "newest exit")
		require.Equal(t, "direct", entries[len(entries)-1].Outbound, "oldest exit")
		for _, e := range entries {
			require.True(t, e.Outbound == "direct" && e.Rule == "group \u00abAdmitted group\u00bb" ||
				e.Outbound == bound && e.Rule == "group \u00abCandidate group\u00bb",
				"exit %q and explanation %q did not come from a single published generation", e.Outbound, e.Rule)
		}
	})
}
