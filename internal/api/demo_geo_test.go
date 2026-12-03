package api

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

// A category-only group still yields a describable rule-set union.
func TestDemoRuleTagsIncludeCategories(t *testing.T) {
	cfg := &model.Config{}
	cfg.Defaults()
	g := model.Group{Name: "Blocked", Categories: []string{"RU-BLOCKED"}, Except: true}
	if got := tagsOf(g); got != "geocat-ru-blocked" {
		t.Fatalf("tags: %s", got)
	}
	g.Countries = []string{"RU"}
	if got := tagsOf(g); got != "[geoip-ru geocat-ru-blocked]" {
		t.Fatalf("tags: %s", got)
	}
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
	d := NewDemo(cfg)
	if st := d.Status(context.Background()).GeoIP; st.Loaded || st.Active != 0 || st.Categories != 2 || st.Error == "" {
		t.Fatalf("status: %+v", st)
	}
	res, err := d.LookupGeo(netip.MustParseAddr("185.199.108.1"), "")
	if err != nil || len(res.Results) != 2 || len(res.Categories) != 1 || res.Categories[0] != "RU-BLOCKED" || res.Country != "" {
		t.Fatalf("lookup: %+v %v", res, err)
	}
}

func TestDemoGeoUpdateHonorsCarrier(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{
		{ID: "edge", Type: model.ConnSingBox, Detour: "carrier", Fallback: model.TargetDirect, Outbound: map[string]any{
			"type": "trojan", "server": "10.77.0.7", "server_port": 443, "password": "example-password",
		}},
		{ID: "carrier", Type: model.ConnSingBox, Disabled: true, Outbound: map[string]any{"type": "direct", "bind_interface": "tun0"}},
	}, GeoIP: model.GeoIP{DownloadVia: "edge", Databases: []model.GeoIPDatabase{
		{ID: "remote", Enabled: true, URL: "https://geo.example/db.mmdb"},
		{ID: "local", File: "/opt/etc/demo.mmdb"},
	}}}
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	demo := NewDemo(cfg)
	h := (&Server{D: demo, Token: "secret"}).Handler()
	update := func(body string) geoResponse {
		t.Helper()
		w := do(t, h, "POST", "/api/geoip/update", body, "secret", lan)
		var res geoResponse
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || w.Code != 200 || !res.Demo || len(res.Databases) < 2 {
			t.Fatalf("update: %d %s", w.Code, w.Body)
		}
		return res
	}

	blocked := update(`{}`)
	if !strings.Contains(blocked.Error, `"edge": detour carrier is unavailable`) || blocked.Databases[0].Present || blocked.Databases[0].Loaded {
		t.Fatalf("blocked remote source: %+v", blocked)
	}
	local := update(`{"id":"local"}`)
	if info := local.Databases[1]; local.Error != "" || !info.Present || !info.Local || !info.Updated.IsZero() {
		t.Fatalf("local fixture: %+v", local)
	}
	result, err := demo.LookupGeo(netip.MustParseAddr("77.88.8.8"), "local")
	if err != nil || result.Country != "RU" {
		t.Fatalf("local lookup: %+v, %v", result, err)
	}

	draft := demo.Config()
	draft.Connections[1].Disabled = false
	if err := demo.Apply(context.Background(), draft); err != nil {
		t.Fatal(err)
	}
	if info := demo.GeoDatabases()[0]; !info.Present || !info.Loaded {
		t.Fatalf("remote source after applying an available carrier: %+v", info)
	}
}
