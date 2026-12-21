package demo

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A category-only group still yields a describable rule-set union.
func TestDemoRuleTagsIncludeCategories(t *testing.T) {
	cfg := &model.Config{}
	cfg.Defaults()
	g := model.Group{Name: "Blocked", Categories: []string{"RU-BLOCKED"}, Except: true}
	require.Equal(t, "geocat-ru-blocked", tagsOf(g), "tags")
	g.Countries = []string{"RU"}
	require.Equal(t, "[geoip-ru geocat-ru-blocked]", tagsOf(g), "tags")
	journal.DescribeRule(cfg, "source_ip_cidr=192.168.7.0/24 && !(rule_set="+tagsOf(g)+")")
}

// Without country databases the demo reports nothing loaded, and labels
// shared by category databases appear once.
func TestDemoGeoCategoriesOnly(t *testing.T) {
	cfg := &model.Config{}
	cfg.Defaults()
	for i, db := range cfg.GeoIP.Databases {
		cfg.GeoIP.Databases[i].Enabled = db.IsCategory()
	}
	d := New(cfg)
	st := d.Status(context.Background()).GeoIP
	require.False(t, st.Loaded, "status: %+v", st)
	require.Equal(t, 0, st.Active, "status: %+v", st)
	require.Equal(t, 2, st.Categories, "status: %+v", st)
	require.NotEmpty(t, st.Error, "status: %+v", st)
	res, err := d.LookupGeo(netip.MustParseAddr("185.199.108.1"), "")
	require.NoError(t, err, "lookup")
	require.Len(t, res.Results, 2, "lookup: %+v", res)
	require.Equal(t, []string{"RU-BLOCKED"}, res.Categories, "lookup: %+v", res)
	require.Empty(t, res.Country, "lookup: %+v", res)
}

func TestDemoGeoLookupPreservesSelectionAndPriority(t *testing.T) {
	// This is a query key in the built-in synthetic table, not a network target.
	const ip = "185.199.108.1"
	mapped := netip.MustParseAddr("::ffff:" + ip)
	d := &Demo{
		cfg: &model.Config{GeoIP: model.GeoIP{Databases: []model.GeoIPDatabase{
			{ID: "not-fetched", Enabled: true},
			{ID: "cat-remote", Kind: model.GeoIPKindCategory, Enabled: true},
			{ID: "disabled", File: "demo-disabled.mmdb"},
			{ID: "first", Name: "Priority", Enabled: true, File: "demo-country.mmdb"},
			{ID: "second", Enabled: true},
			{ID: "cat-local", Kind: model.GeoIPKindCategory, Enabled: true, File: "demo-category.mmdb"},
		}}},
		geoFetched: map[string]bool{"cat-remote": true, "second": true},
	}
	all := daemon.GeoLookup{IP: ip, Country: "NL", Database: "first", Categories: []string{"RU-BLOCKED"},
		Results: []daemon.GeoLookupResult{
			{ID: "not-fetched", Name: "not-fetched", Kind: "country", Enabled: true, Error: "database not downloaded yet"},
			{ID: "cat-remote", Name: "cat-remote", Kind: "category", Enabled: true, Country: "RU-BLOCKED"},
			{ID: "first", Name: "Priority", Kind: "country", Enabled: true, Country: "NL"},
			{ID: "second", Name: "second", Kind: "country", Enabled: true, Country: "NL"},
			{ID: "cat-local", Name: "cat-local", Kind: "category", Enabled: true, Country: "RU-BLOCKED"},
		},
	}
	for _, tt := range []struct {
		name string
		demo *Demo
		ip   netip.Addr
		id   string
		want daemon.GeoLookup
		err  string
	}{
		{"all enabled in configuration order", d, mapped, "", all, ""},
		{"explicit disabled database", d, mapped, "disabled", daemon.GeoLookup{
			IP: ip, Country: "NL", Database: "disabled", Results: []daemon.GeoLookupResult{
				{ID: "disabled", Name: "disabled", Kind: "country", Country: "NL"},
			},
		}, ""},
		{"known database without matching label", d, netip.MustParseAddr("2001:db8::1"), "first", daemon.GeoLookup{
			IP: "2001:db8::1", Results: []daemon.GeoLookupResult{
				{ID: "first", Name: "Priority", Kind: "country", Enabled: true},
			},
		}, ""},
		{"unknown explicit database", d, mapped, "absent", daemon.GeoLookup{IP: ip, Results: []daemon.GeoLookupResult{}}, `unknown database "absent"`},
		{"no databases", &Demo{cfg: &model.Config{}}, mapped, "", daemon.GeoLookup{IP: ip, Results: []daemon.GeoLookupResult{}}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.demo.LookupGeo(tt.ip, tt.id)
			if tt.err == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, tt.err)
			}
			require.Equal(t, tt.want, got)
		})
	}
	t.Run("returned results are detached", func(t *testing.T) {
		got, err := d.LookupGeo(mapped, "")
		require.NoError(t, err, "lookup before caller edits")
		require.NotEmpty(t, got.Results, "lookup before caller edits")
		require.NotEmpty(t, got.Categories, "lookup before caller edits")
		got.Results[0].Error = "caller change"
		got.Categories[0] = "caller change"
		again, err := d.LookupGeo(mapped, "")
		require.NoError(t, err, "lookup after caller edits")
		require.Equal(t, all, again, "lookup after caller edits")
	})
}

func TestDemoGeoLookupSharesAvailabilitySafely(t *testing.T) {
	d := &Demo{
		cfg: &model.Config{GeoIP: model.GeoIP{Databases: []model.GeoIPDatabase{
			{ID: "loaded", Enabled: true},
			{ID: "to-load", Enabled: true},
		}}},
		geoFetched: map[string]bool{"loaded": true},
	}
	ip := netip.MustParseAddr("185.199.108.1")
	check := func(t *testing.T, id string) {
		t.Helper()
		got, err := d.LookupGeo(ip, id)
		require.NoError(t, err, "lookup of %q", id)
		require.Equal(t, "NL", got.Country, "lookup of %q", id)
		require.Equal(t, id, got.Database, "lookup of %q", id)
	}
	t.Run("concurrent availability", func(t *testing.T) {
		t.Run("lookup", func(t *testing.T) {
			t.Parallel()
			check(t, "loaded")
		})
		t.Run("mark available", func(t *testing.T) {
			t.Parallel()
			require.NoError(t, d.UpdateGeo(t.Context(), "to-load"))
			check(t, "to-load")
		})
	})
}

func TestDemoGeoUpdatePreservesAvailability(t *testing.T) {
	for _, tt := range []struct {
		name        string
		id          string
		via         string
		carrierUp   bool
		localOnly   bool
		fresh       bool
		wantErr     string
		wantPresent string
		wantLoaded  string
	}{
		{name: "implicit direct on fresh demo", fresh: true, wantPresent: "local,first,last", wantLoaded: "local,first,last"},
		{name: "explicit direct route", via: "direct", wantPresent: "local,first,existing,last", wantLoaded: "local,first,last"},
		{name: "available carrier", via: "edge", carrierUp: true, wantPresent: "local,first,existing,last", wantLoaded: "local,first,last"},
		{
			name: "unavailable carrier", via: "edge",
			wantErr:     `GeoIP download via "edge": detour carrier is unavailable`,
			wantPresent: "local,existing", wantLoaded: "local",
		},
		{
			name: "unavailable route with no enabled remotes", via: "edge",
			localOnly: true, wantPresent: "local,existing", wantLoaded: "local",
		},
		{
			name: "explicit disabled database", id: "disabled", via: "edge", carrierUp: true,
			wantPresent: "local,disabled,existing", wantLoaded: "local",
		},
		{
			name: "explicit local on unavailable route", id: "local", via: "edge",
			wantPresent: "local,existing", wantLoaded: "local",
		},
		{
			name: "unknown database on unavailable route", id: "missing", via: "edge",
			wantErr:     `unknown database "missing"`,
			wantPresent: "local,existing", wantLoaded: "local",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := &Demo{
				cfg: &model.Config{
					Connections: []model.Connection{
						{ID: "edge", Detour: "carrier", Fallback: model.TargetDirect},
						{ID: "carrier", Disabled: !tt.carrierUp},
					},
					GeoIP: model.GeoIP{DownloadVia: tt.via, Databases: []model.GeoIPDatabase{
						{ID: "local", Enabled: true, File: "synthetic.mmdb"},
						{ID: "first", Enabled: !tt.localOnly},
						{ID: "disabled"},
						{ID: "existing"},
						{ID: "last", Enabled: !tt.localOnly},
					}},
				},
			}
			if !tt.fresh {
				d.geoFetched = map[string]bool{"existing": true}
			}
			err := d.UpdateGeo(t.Context(), tt.id)
			if tt.wantErr == "" {
				require.NoError(t, err, "update %q", tt.id)
			} else {
				require.EqualError(t, err, tt.wantErr, "update %q", tt.id)
			}
			var present, loaded []string
			for _, db := range d.GeoDatabases() {
				if db.Present {
					present = append(present, db.ID)
				}
				if db.Loaded {
					loaded = append(loaded, db.ID)
				}
			}
			assert.Equal(t, tt.wantPresent, strings.Join(present, ","), "present databases")
			assert.Equal(t, tt.wantLoaded, strings.Join(loaded, ","), "loaded databases")
		})
	}
}

func TestDemoGeoUpdateSubscription(t *testing.T) {
	for _, tt := range []struct {
		name        string
		sub         model.Subscription
		connections []model.Connection
		wantErr     string
		wantPresent string
	}{
		{
			name:        "auto subscription with active member succeeds",
			sub:         model.Subscription{ID: "feed", Mode: model.SubscriptionAuto},
			connections: []model.Connection{{ID: "m1", Type: model.ConnLink, Subscription: "feed"}},
			wantPresent: "local,remote,existing",
		},
		{
			name:        "manual subscription with selected active member succeeds",
			sub:         model.Subscription{ID: "feed", Mode: model.SubscriptionManual, Selected: "m2"},
			connections: []model.Connection{{ID: "m1", Type: model.ConnLink, Subscription: "feed"}, {ID: "m2", Type: model.ConnLink, Subscription: "feed"}},
			wantPresent: "local,remote,existing",
		},
		{
			name:        "disabled subscription fails without updating remotes",
			sub:         model.Subscription{ID: "feed", Mode: model.SubscriptionAuto, Disabled: true},
			connections: []model.Connection{{ID: "m1", Type: model.ConnLink, Subscription: "feed"}},
			wantErr:     `GeoIP download via "feed": subscription is disabled`,
			wantPresent: "local,existing",
		},
		{
			name:        "selection required subscription fails without updating remotes",
			sub:         model.Subscription{ID: "feed", Mode: model.SubscriptionManual, SelectionRequired: true},
			connections: []model.Connection{{ID: "m1", Type: model.ConnLink, Subscription: "feed"}},
			wantErr:     `GeoIP download via "feed": subscription requires selecting a connection`,
			wantPresent: "local,existing",
		},
		{
			name:        "empty subscription has no active exit",
			sub:         model.Subscription{ID: "feed", Mode: model.SubscriptionAuto},
			wantErr:     `GeoIP download via "feed": subscription has no active exit`,
			wantPresent: "local,existing",
		},
		{
			name:        "all members disabled has no active exit",
			sub:         model.Subscription{ID: "feed", Mode: model.SubscriptionAuto},
			connections: []model.Connection{{ID: "m1", Type: model.ConnLink, Subscription: "feed", Disabled: true}},
			wantErr:     `GeoIP download via "feed": subscription has no active exit`,
			wantPresent: "local,existing",
		},
		{
			name: "active member with unavailable detour carrier fails",
			sub:  model.Subscription{ID: "feed", Mode: model.SubscriptionAuto},
			connections: []model.Connection{
				{ID: "m1", Type: model.ConnLink, Subscription: "feed", Detour: "carrier"},
				{ID: "carrier", Type: model.ConnLink, Disabled: true},
			},
			wantErr:     `GeoIP download via "feed": detour carrier is unavailable`,
			wantPresent: "local,existing",
		},
		{
			name: "UDP-only active member fails without updating remotes",
			sub:  model.Subscription{ID: "feed", Mode: model.SubscriptionAuto},
			connections: []model.Connection{{
				ID: "m1", Type: model.ConnSingBox, Subscription: "feed",
				Outbound: map[string]any{"type": "socks", "server": "192.0.2.10", "server_port": 1080, "network": "udp"},
			}},
			wantErr:     `GeoIP download via "feed": active exit is not a TCP-capable tunnel`,
			wantPresent: "local,existing",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := &Demo{
				cfg: &model.Config{
					Subscriptions: []model.Subscription{tt.sub},
					Connections:   tt.connections,
					GeoIP: model.GeoIP{
						DownloadVia: "feed",
						Databases: []model.GeoIPDatabase{
							{ID: "local", Enabled: true, File: "synthetic.mmdb"},
							{ID: "remote", Enabled: true},
							{ID: "existing"},
						},
					},
				},
				geoFetched: map[string]bool{"existing": true},
			}
			err := d.UpdateGeo(t.Context(), "")
			if tt.wantErr == "" {
				require.NoError(t, err, "UpdateGeo")
			} else {
				require.EqualError(t, err, tt.wantErr, "UpdateGeo")
			}
			var present []string
			for _, db := range d.GeoDatabases() {
				if db.Present {
					present = append(present, db.ID)
				}
			}
			assert.Equal(t, tt.wantPresent, strings.Join(present, ","), "present databases")
		})
	}
}
