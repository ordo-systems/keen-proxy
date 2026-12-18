package api

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/daemon"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

func TestDemoStatusRegressionRouterTimezoneJSON(t *testing.T) {
	s := &Server{D: &Demo{cfg: &model.Config{}}, Token: "test-token"}
	w := do(t, s.Handler(), http.MethodGet, "/api/status", "", s.Token, lan)
	var got struct {
		RouterTimezone         string `json:"router_timezone"`
		RouterUTCOffsetMinutes *int   `json:"router_utc_offset_minutes"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || got.RouterTimezone != "UTC" || got.RouterUTCOffsetMinutes == nil || *got.RouterUTCOffsetMinutes != 0 {
		t.Fatalf("demo status router timezone = %+v (HTTP %d)", got, w.Code)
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
	if got := d.Status(ctx); !reflect.DeepEqual(got, want) {
		t.Fatalf("empty status = %+v, want %+v", got, want)
	}
	d.cfg.GeoIP.Databases = []model.GeoIPDatabase{
		{ID: "runetfreedom-ru", Enabled: true},
		{ID: "ip-location-db", Enabled: true}, // Enabled but not present.
		{ID: "dbip", File: "unused.mmdb"},     // Present but disabled.
	}
	d.geoFetched = map[string]bool{"runetfreedom-ru": true}
	want.GeoIP.Categories = 1
	if got := d.Status(ctx); !reflect.DeepEqual(got, want) {
		t.Fatalf("categories-only status = %+v, want %+v", got, want)
	}
	d.geoFetched["ip-location-db"] = true
	if geo := d.Status(ctx).GeoIP; !geo.Loaded || geo.Active != 1 || geo.Error != "" || geo.Attributions != nil {
		t.Fatalf("one available country database without a license credit = %+v", geo)
	}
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
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("demo status = %+v, want %+v", got, want)
			}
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
		if !d.mu.TryLock() {
			t.Fatal("status did not release its lock")
		}
		d.mu.Unlock()
	}

	for _, want := range []publication{current, old} {
		<-handoff
		if got := snapshot(); got != want {
			t.Fatalf("published status = %+v, want %+v", got, want)
		}
		// The writer is paused, so detect a leaked lock before resuming it.
		assertUnlocked()
		handoff <- struct{}{}
	}
	for range 200 {
		if got := snapshot(); got != old && got != current {
			t.Fatalf("status mixed distinct publications: %+v", got)
		}
	}
	<-done
	assertUnlocked()
}
