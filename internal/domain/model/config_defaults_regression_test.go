package model

import (
	"reflect"
	"testing"
)

func TestConfigDefaultsScalarsAndEmptyCollections(t *testing.T) {
	fresh := Config{
		SchemaVersion: 1,
		API:           API{Listen: "0.0.0.0:8086", TokenFile: "/opt/etc/keenproxy/token"},
		LAN:           LAN{Interface: "br0"},
		DNS:           DNS{Listen: "0.0.0.0:5354", Fallback: "127.0.0.1:53"},
		Failover:      Failover{URL: "http://cp.cloudflare.com/generate_204", Interval: 15, DownAfter: 60, UpAfter: 120},
		Intercept:     Intercept{Mode: "redirect", TCPPort: 7901, UDPPort: 7902, FWMark: 0x2000, RouteTable: 120},
		GeoIP: GeoIP{Databases: []GeoIPDatabase{
			{ID: "dbip", Enabled: true}, {ID: "ip-location-db"}, {ID: "loyalsoldier"},
			{ID: "runetfreedom-ru"}, {ID: "runetfreedom-services"},
		}},
	}
	configured := Config{
		SchemaVersion: -2,
		API:           API{Listen: "192.0.2.1:1234", TokenFile: "/synthetic/panel-token", NoTokenFrom: []string{}},
		LAN:           LAN{Interface: " demo0 ", AdditionalInterfaces: lanInterfaceNames{}},
		DNS:           DNS{Listen: "192.0.2.2:2345", Fallback: "192.0.2.3:3456", Upstreams: []string{}, Bootstrap: map[string]string{}},
		Failover:      Failover{URL: "https://probe.example/check", Interval: -17, DownAfter: 47, UpAfter: 109},
		Intercept:     Intercept{Mode: "tproxy", TCPPort: 4101, UDPPort: 5202, FWMark: 0x4242, RouteTable: 307},
		GeoIP:         GeoIP{Databases: []GeoIPDatabase{}},
		Connections:   []Connection{},
		Subscriptions: []Subscription{},
		Groups:        []Group{},
		Networks:      []Network{},
		Clients:       []Client{},
	}
	configuredWant := configured
	configuredWant.GeoIP = fresh.GeoIP
	configuredWant.DNS.Bootstrap = map[string]string{}
	partial := Config{API: API{TokenFile: "/synthetic/token-only"}, Intercept: Intercept{UDPPort: 5202}, Failover: Failover{DownAfter: 47}}
	partialWant := fresh
	partialWant.API.TokenFile = "/synthetic/token-only"
	partialWant.Intercept.UDPPort = 5202
	partialWant.Failover.DownAfter = 47
	for _, tc := range []struct {
		name string
		in   Config
		want Config
	}{
		{"zero retains nil collections", Config{}, fresh},
		{"set values and empty collections", configured, configuredWant},
		{"independent sibling defaults", partial, partialWant},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.in
			for pass := 1; pass <= 2; pass++ {
				cfg.Defaults()
				if !reflect.DeepEqual(cfg, tc.want) {
					t.Errorf("pass %d: config = %+v, want %+v", pass, cfg, tc.want)
				}
			}
		})
	}
}

func TestConfigDefaultsLegacyNormalizationAndOwnership(t *testing.T) {
	const oldLink = " \ttt://legacy.example \n"
	legacy := &TrustTunnel{Link: oldLink, Binary: "/synthetic/legacy-client", SocksPort: 3128}
	conflict := TrustTunnel{Link: "tt://other.example"}
	countries := []string{" jp ", "\tde\n", "jp", "\t"}
	groups := []Group{
		{Name: "later-name", Countries: countries, Categories: []string{" \u00a0\u0142ab \t", "a"}, DisabledCountries: []string{" jP "}, DisabledCategories: []string{" z ", "a"}, Entries: []string{" Keep.Example "}},
		{Name: "earlier-name", Countries: []string{}, DisabledCategories: []string{}},
	}
	subscriptions := []Subscription{
		{ID: "second-id", AutoUpdate: true},
		{ID: "first-id", Mode: "manual", AutoUpdate: true, RefreshInterval: 750},
		{ID: "local", Disabled: true},
	}
	connections := []Connection{
		{ID: "migrate", Type: "trusttunnel", TrustTunnel: legacy, Disabled: true, Fallback: "direct"},
		{ID: "conflict", Type: "link", Link: " tt://keep.example ", TrustTunnel: &conflict},
		{ID: "redundant", Type: "link", Link: oldLink, TrustTunnel: legacy},
	}
	cfg := Config{
		Groups: groups, Subscriptions: subscriptions, Connections: connections,
		GeoIP: GeoIP{DownloadVia: "direct", File: "/synthetic/legacy.mmdb", URL: "https://ignored.example/db"},
	}
	wantGroups := []Group{
		{Name: "later-name", Countries: []string{"JP", "DE", "JP", ""}, Categories: []string{"\u0141AB", "A"}, DisabledCountries: []string{"JP"}, DisabledCategories: []string{"Z", "A"}, Entries: []string{" Keep.Example "}},
		{Name: "earlier-name", Countries: []string{}, DisabledCategories: []string{}},
	}
	wantSubscriptions := []Subscription{
		{ID: "second-id", Mode: "auto", AutoUpdate: true, RefreshInterval: 600},
		{ID: "first-id", Mode: "manual", AutoUpdate: true, RefreshInterval: 750},
		{ID: "local", Mode: "auto", Disabled: true},
	}
	wantConnections := []Connection{
		{ID: "migrate", Type: "link", Link: "tt://legacy.example", Disabled: true, Fallback: "direct"},
		{ID: "conflict", Type: "link", Link: " tt://keep.example ", TrustTunnel: &TrustTunnel{Link: "tt://other.example"}},
		{ID: "redundant", Type: "link", Link: oldLink},
	}
	wantGeo := GeoIP{DownloadVia: "direct", Databases: []GeoIPDatabase{
		{ID: "custom", Name: "Custom", File: "/synthetic/legacy.mmdb", Enabled: true},
		{ID: "dbip"}, {ID: "ip-location-db"}, {ID: "loyalsoldier"}, {ID: "runetfreedom-ru"}, {ID: "runetfreedom-services"},
	}}
	for pass := 1; pass <= 2; pass++ {
		cfg.Defaults()
		for _, check := range []struct {
			name      string
			got, want any
		}{
			{"groups", cfg.Groups, wantGroups},
			{"subscriptions", cfg.Subscriptions, wantSubscriptions},
			{"connections", cfg.Connections, wantConnections},
			{"geoip", cfg.GeoIP, wantGeo},
			{"caller-owned groups", groups, wantGroups},
			{"caller-owned labels", countries, []string{"JP", "DE", "JP", ""}},
			{"caller-owned subscriptions", subscriptions, wantSubscriptions},
			{"caller-owned connections", connections, wantConnections},
			{"detached legacy payload", *legacy, TrustTunnel{Link: oldLink, Binary: "/synthetic/legacy-client", SocksPort: 3128}},
		} {
			if !reflect.DeepEqual(check.got, check.want) {
				t.Errorf("pass %d: %s = %+v, want %+v", pass, check.name, check.got, check.want)
			}
		}
	}
}

func TestConfigDefaultsDatabasePriorityAndIndependence(t *testing.T) {
	const legacyURL = "https://legacy.example/db"
	existing := []GeoIPDatabase{{ID: "loyalsoldier", Enabled: true}, {ID: "dbip"}}
	cfg := Config{GeoIP: GeoIP{Databases: existing, URL: legacyURL}}
	want := GeoIP{URL: legacyURL, Databases: []GeoIPDatabase{
		{ID: "loyalsoldier", Enabled: true}, {ID: "dbip"}, {ID: "ip-location-db"}, {ID: "runetfreedom-ru"}, {ID: "runetfreedom-services"},
	}}
	for pass := 1; pass <= 2; pass++ {
		cfg.Defaults()
		if !reflect.DeepEqual(cfg.GeoIP, want) {
			t.Errorf("pass %d: geoip = %+v, want %+v", pass, cfg.GeoIP, want)
		}
	}

	var first, second Config
	first.Defaults()
	second.Defaults()
	if len(first.GeoIP.Databases) == 0 || len(second.GeoIP.Databases) == 0 {
		t.Fatal("fresh database list is missing")
	}
	first.GeoIP.Databases[0].Enabled = false
	first.Defaults()
	if got := first.GeoIP.Databases[0]; got != (GeoIPDatabase{ID: "dbip"}) {
		t.Errorf("edited dbip = %+v, want disabled dbip", got)
	}
	if got := second.GeoIP.Databases[0]; got != (GeoIPDatabase{ID: "dbip", Enabled: true}) {
		t.Errorf("independent dbip = %+v, want enabled dbip", got)
	}
}
