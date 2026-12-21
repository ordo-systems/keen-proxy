package demo

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDemoActiveSubscriptionRouting(t *testing.T) {
	member := func(feed, id, ip string, disabled bool) model.Connection {
		return model.Connection{ID: id, Subscription: feed, Type: model.ConnLink, Link: "socks5://" + ip + ":1080", Disabled: disabled}
	}
	cfg := &model.Config{
		Subscriptions: []model.Subscription{
			{ID: "regional", URL: "https://feeds.example/regional", Mode: model.SubscriptionAuto},
			{ID: "single", URL: "https://feeds.example/single", Mode: model.SubscriptionAuto},
			{ID: "manual", URL: "https://feeds.example/manual", Mode: model.SubscriptionManual, Selected: "manual-pin", ManualBackups: []string{"manual-backup"}},
			{ID: "off-feed", URL: "https://feeds.example/off", Mode: model.SubscriptionAuto, Disabled: true},
			{ID: "off-pin", URL: "https://feeds.example/off-pin", Mode: model.SubscriptionManual, Selected: "inactive-pin", ManualBackups: []string{"active-backup"}},
			{ID: "empty", URL: "https://feeds.example/empty", Mode: model.SubscriptionAuto},
		},
		Connections: []model.Connection{
			member("regional", "regional-off", "192.0.2.10", true),
			member("regional", "regional-z", "192.0.2.11", false),
			member("regional", "regional-a", "192.0.2.12", false),
			member("single", "single-exit", "192.0.2.13", false),
			member("manual", "manual-backup", "192.0.2.14", false),
			member("manual", "manual-pin", "192.0.2.15", false),
			member("off-feed", "usable-member", "192.0.2.16", false),
			member("off-pin", "inactive-pin", "192.0.2.17", true),
			member("off-pin", "active-backup", "192.0.2.18", false),
		},
	}
	cfg.Defaults()
	require.NoError(t, cfg.Validate(), "invalid subscription fixture")
	for _, tc := range []struct{ name, target, want string }{
		{"auto skips disabled and uses configuration order", "regional", "regional-z"},
		{"auto accepts a single active member", "single", "single-exit"},
		{"manual uses the pin rather than the first member", "manual", "manual-pin"},
		{"disabled feed blocks despite an enabled member", "off-feed", "block"},
		{"disabled manual pin blocks despite an enabled backup", "off-pin", "block"},
		{"empty feed blocks", "empty", "block"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, demoActive(cfg, tc.target), "subscription %q", tc.target)
		})
	}
}

func TestDemoActiveConnectionRouting(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{
		{ID: "primary", Type: model.ConnLink, Link: "socks5://198.51.100.10:1080", Fallback: "reserve"},
		{ID: "reserve", Type: model.ConnLink, Link: "socks5://198.51.100.11:1080", Fallback: model.TargetDirect},
		{ID: "off-with-backup", Type: model.ConnLink, Link: "socks5://198.51.100.12:1080", Disabled: true, Fallback: "reserve"},
		{ID: "off-without-backup", Type: model.ConnLink, Link: "socks5://198.51.100.13:1080", Disabled: true},
	}}
	cfg.Defaults()
	require.NoError(t, cfg.Validate(), "invalid connection fixture")
	for _, tc := range []struct{ name, target, want string }{
		{"explicit direct", "direct", "direct"},
		{"explicit block", "block", "block"},
		{"first connection simulates failure", "primary", "reserve"},
		{"later connection stays on its primary", "reserve", "reserve"},
		{"disabled connection uses enabled backup", "off-with-backup", "reserve"},
		{"no available exit blocks", "off-without-backup", "block"},
		{"unknown target blocks", "removed-profile", "block"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, demoActive(cfg, tc.target), "target %q", tc.target)
		})
	}
}

func TestDemoStatusRegressionEmptyAndCategories(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // Synthetic status is available even when the caller disconnects.
	zero := 0
	d := &Demo{cfg: &model.Config{}}
	want := daemon.Status{
		OnlineDevices: 3, Firewall: true,
		RouterTimezone: "UTC", RouterUTCOffsetMinutes: &zero,
		GeoIP:         daemon.GeoInfo{Error: "no country databases are available"},
		ConnCountries: map[string]string{},
		Health:        map[string]daemon.ConnHealth{},
	}
	require.Equal(t, want, d.Status(ctx), "empty status")
	d.cfg.GeoIP.Databases = []model.GeoIPDatabase{
		{ID: "runetfreedom-ru", Enabled: true},
		{ID: "ip-location-db", Enabled: true}, // Enabled but not present.
		{ID: "dbip", File: "unused.mmdb"},     // Present but disabled.
	}
	d.geoFetched = map[string]bool{"runetfreedom-ru": true}
	want.GeoIP.Categories = 1
	require.Equal(t, want, d.Status(ctx), "categories-only status")
	d.geoFetched["ip-location-db"] = true
	geo := d.Status(ctx).GeoIP
	require.True(t, geo.Loaded, "one available country database without a license credit = %+v", geo)
	require.Equal(t, 1, geo.Active, "one available country database without a license credit = %+v", geo)
	require.Empty(t, geo.Error, "one available country database without a license credit = %+v", geo)
	require.Nil(t, geo.Attributions, "one available country database without a license credit = %+v", geo)
}

func TestDemoStatusRegressionSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Date(1999, time.August, 3, 10, 0, 0, 0, time.UTC)
		d := &Demo{started: started, geoFetched: map[string]bool{"loyalsoldier": true, "ip-location-db": true}, cfg: &model.Config{
			Intercept: model.Intercept{Mode: model.InterceptTProxy},
			DNS:       model.DNS{Listen: "192.0.2.1:53"},
			Clients:   []model.Client{{Name: "desktop"}, {Name: "phone"}},
			Groups: []model.Group{
				{Entries: []string{"a.example", "b.example"}, DisabledEntries: []string{"b.example"}},
				{Entries: []string{"c.example"}, Disabled: true},
				{Countries: []string{"FI"}},
			},
			GeoIP: model.GeoIP{Databases: []model.GeoIPDatabase{
				{ID: "loyalsoldier", Enabled: true},
				{ID: "custom", Enabled: true, File: "fictional.mmdb"},
				{ID: "ip-location-db", Enabled: true}, // Built-in without a credit.
				{ID: "dbip", Enabled: true, File: "never-opened.mmdb"},
				{ID: "category", Kind: model.GeoIPKindCategory, Enabled: true, File: "fictional.srs"},
			}},
			Connections: []model.Connection{
				{ID: "primary", Fallback: "middle"},
				{ID: "off", Disabled: true, Fallback: "middle"},
				{ID: "orphan", Detour: "off"},
				{ID: "middle", Fallback: "tail"},
				{ID: "tail", Fallback: "direct"},
				{ID: "standalone"},
				{ID: "fed", Detour: "tail", Subscription: "feed"},
				{ID: "branch", Fallback: "standalone"},
			},
			Subscriptions: []model.Subscription{{ID: "feed", Mode: model.SubscriptionAuto, AutoUpdate: true, RefreshInterval: 300}},
		}}

		assertStatus := func(got daemon.Status, now time.Time) {
			t.Helper()
			checked := now.Add(-4 * time.Second)
			zero := 0
			want := daemon.Status{
				Started: started, Mode: "tproxy", Connections: 8, Groups: 3, Entries: 3,
				RouterTimezone: "UTC", RouterUTCOffsetMinutes: &zero,
				Clients: 2, OnlineDevices: 5, DNS: "192.0.2.1:53", Firewall: true,
				GeoIP: daemon.GeoInfo{
					Loaded: true, Built: time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location()).Format(time.DateOnly),
					Type: "Synthetic demo", Active: 4, Categories: 1,
					Attributions: []daemon.GeoAttribution{
						{Text: "Includes GeoLite2 data created by MaxMind", URL: "https://www.maxmind.com"},
						{Text: "IP Geolocation by DB-IP", URL: "https://db-ip.com/"},
					},
				},
				ConnCountries: map[string]string{"primary": "FI", "middle": "SE", "tail": "EE", "standalone": "LV", "fed": "FI", "branch": "NL"},
				Failover: map[string]daemon.FailoverInfo{
					"primary": {Active: "middle", Chain: []string{"primary", "middle", "tail", "direct"}},
					"off":     {Active: "middle", Chain: []string{"middle", "tail", "direct"}},
					"orphan":  {Active: "block", Chain: []string{"block"}},
					"middle":  {Active: "middle", Chain: []string{"middle", "tail", "direct"}},
					"tail":    {Active: "tail", Chain: []string{"tail", "direct"}},
					"branch":  {Active: "branch", Chain: []string{"branch", "standalone"}},
				},
				Health: map[string]daemon.ConnHealth{
					"primary":    {Checked: checked, Since: now.Add(-3 * time.Minute), Error: "dial tcp 203.0.113.10:51820: i/o timeout"},
					"off":        {Error: "connection is disabled"},
					"orphan":     {Error: "detour carrier is unavailable"},
					"middle":     {OK: true, Checked: checked, Since: started, Latency: 60},
					"tail":       {OK: true, Checked: checked, Since: started, Latency: 60},
					"standalone": {OK: true, Checked: checked, Since: started, Latency: 83},
					"fed":        {OK: true, Checked: checked, Since: started, Latency: 198},
					"branch":     {OK: true, Checked: checked, Since: started, Latency: 60},
				},
				Subscriptions: map[string]daemon.SubscriptionInfo{
					"feed": {
						Active: "fed", Members: []string{"fed"}, LastCheck: started, LastUpdated: started,
						NextCheck: started.Add(5 * time.Minute),
						Userinfo: &subscription.Userinfo{
							Upload: 12 << 30, Download: 47 << 30, Total: 200 << 30, Expire: now.AddDate(0, 1, 0).Unix(),
						},
					},
				},
			}
			require.Equal(t, want, got, "demo status")
		}

		now := time.Now()
		first := d.Status(t.Context())
		assertStatus(first, now)
		other := d.Status(t.Context())
		// Editing a returned snapshot must not alter another or a later one.
		delete(first.ConnCountries, "primary")
		delete(first.Health, "primary")
		first.Failover["primary"].Chain[0] = "edited"
		delete(first.Failover, "off")
		first.GeoIP.Attributions[0].Text = "edited"
		first.Subscriptions["feed"].Members[0] = "edited"
		first.Subscriptions["feed"].Userinfo.Total = 0
		delete(first.Subscriptions, "feed")
		assertStatus(other, now)

		// Cross a real calendar month in fake time; startup fields stay fixed.
		time.Sleep(32 * 24 * time.Hour)
		assertStatus(d.Status(t.Context()), time.Now())
	})
}

func TestDemoStatusRegressionLock(t *testing.T) {
	// A configuration and its geo availability are published under the same
	// mutex. Readers must never see a mix; -race also checks the shared reads.
	first := &model.Config{Intercept: model.Intercept{Mode: "redirect"}, DNS: model.DNS{Listen: "192.0.2.1:53"},
		GeoIP: model.GeoIP{Databases: []model.GeoIPDatabase{{ID: "remote", Enabled: true}}}}
	second := &model.Config{Intercept: model.Intercept{Mode: "tproxy"}, DNS: model.DNS{Listen: "192.0.2.2:53"},
		GeoIP: model.GeoIP{Databases: []model.GeoIPDatabase{{ID: "remote", Enabled: true}}}}
	d := &Demo{cfg: first}
	present := map[string]bool{"remote": true}
	ctx := t.Context()
	publish := func(cfg *model.Config, fetched map[string]bool) {
		d.mu.Lock()
		d.cfg, d.geoFetched = cfg, fetched
		d.mu.Unlock()
	}
	handoff, done := make(chan struct{}), make(chan struct{})
	checkpoint := func() bool {
		// If a snapshot assertion stops the reader, the test context releases
		// the writer rather than leaving it waiting for an acknowledgment.
		select {
		case handoff <- struct{}{}:
		case <-ctx.Done():
			return false
		}
		select {
		case <-handoff:
			return true
		case <-ctx.Done():
			return false
		}
	}
	go func() {
		defer close(done)
		publish(second, present)
		if !checkpoint() {
			return
		}
		publish(first, nil)
		if !checkpoint() {
			return
		}
		// No handoffs between updates and reads in the stress phase.
		for range 200 {
			publish(second, present)
			publish(first, nil)
		}
	}()

	type publication struct {
		mode, dns string
		geoLoaded bool
	}
	old := publication{"redirect", "192.0.2.1:53", false}
	current := publication{"tproxy", "192.0.2.2:53", true}
	snapshot := func() publication {
		st := d.Status(ctx)
		return publication{st.Mode, st.DNS, st.GeoIP.Loaded}
	}
	assertUnlocked := func() {
		t.Helper()
		require.True(t, d.mu.TryLock(), "status did not release its lock")
		d.mu.Unlock()
	}

	for _, want := range []publication{current, old} {
		<-handoff
		require.Equal(t, want, snapshot(), "published status")
		// The writer is paused, so detect a leaked lock before resuming it.
		assertUnlocked()
		handoff <- struct{}{}
	}
	for range 200 {
		got := snapshot()
		require.True(t, got == old || got == current, "status mixed distinct publications: %+v", got)
	}
	<-done
	assertUnlocked()
}

func TestDemoHostsSyntheticOrder(t *testing.T) {
	d := &Demo{cfg: &model.Config{
		Connections: []model.Connection{
			{ID: "primary", Fallback: "backup"},
			{ID: "unrelated-off", Disabled: true},
			{ID: "backup"},
			{ID: "unused"},
		},
		Groups: []model.Group{
			{Target: "primary", Entries: []string{"*.z.example", "inactive.example", "a.example"}, DisabledEntries: []string{"inactive.example"}},
			{Target: "primary", Entries: []string{"disabled-group.example"}, Disabled: true},
			{Target: "backup", Entries: []string{"second.example"}},
			{Target: "direct", Entries: []string{"direct.example"}},
		},
	}}
	for _, tt := range []struct {
		name, tag string
		want      []string
	}{
		{"resolved_groups_in_entry_order", "backup", []string{"z.example", "www.z.example", "a.example", "www.a.example", "second.example", "www.second.example"}},
		{"direct_defaults_after_groups", "direct", []string{"direct.example", "www.direct.example", "ya.ru", "mail.ru", "vk.com", "gosuslugi.ru", "ozon.ru", "wb.ru", "avito.ru"}},
		{"enabled_exit_without_groups", "unused", []string{"api.example.com", "cdn.example.net"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d.mu.Lock()
			got := d.demoHosts(tt.tag)
			d.mu.Unlock()
			assert.Equal(t, tt.want, got, "hosts for %s", tt.tag)
		})
	}
}
