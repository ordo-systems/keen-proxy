package api

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
)

func TestGeoEndpoints(t *testing.T) {
	cfg := &model.Config{}
	cfg.Defaults()
	s := &Server{D: demo.New(cfg), Token: "secret"}
	h := s.Handler()
	if w := do(t, h, "POST", "/api/geoip/lookup", `{"ip":"77.88.8.8"}`, "", lan); w.Code != 401 {
		t.Fatal("authorization required", w.Code)
	}
	for _, body := range []string{`{"ip":"example.com"}`, `{"ip":"fe80::1%eth0"}`, `{"ip":"1.1.1.1","extra":1}`} {
		if w := do(t, h, "POST", "/api/geoip/lookup", body, "secret", lan); w.Code != 400 {
			t.Errorf("%s: %d", body, w.Code)
		}
	}
	w := do(t, h, "POST", "/api/geoip/lookup", `{"ip":"77.88.8.8"}`, "secret", lan)
	var res daemon.GeoLookup
	json.Unmarshal(w.Body.Bytes(), &res)
	if w.Code != 200 || res.Country != "RU" || res.Database != "dbip" || len(res.Results) != 1 {
		t.Fatalf("enabled: %d %s", w.Code, w.Body)
	}
	// A disabled database is tested only on request and only after a download.
	w = do(t, h, "POST", "/api/geoip/lookup", `{"ip":"77.88.8.8","id":"loyalsoldier"}`, "secret", lan)
	if !strings.Contains(w.Body.String(), "not downloaded") {
		t.Fatalf("before download: %s", w.Body)
	}
	if w := do(t, h, "POST", "/api/geoip/update", `{"id":"loyalsoldier"}`, "secret", lan); w.Code != 200 || !strings.Contains(w.Body.String(), `"demo":true`) {
		t.Fatalf("download: %d %s", w.Code, w.Body)
	}
	w = do(t, h, "POST", "/api/geoip/lookup", `{"ip":"77.88.8.8","id":"loyalsoldier"}`, "secret", lan)
	json.Unmarshal(w.Body.Bytes(), &res)
	if res.Country != "RU" || res.Results[0].Enabled {
		t.Fatalf("disabled database: %s", w.Body)
	}
	if w := do(t, h, "POST", "/api/geoip/lookup", `{"ip":"77.88.8.8","id":"nope"}`, "secret", lan); w.Code != 400 {
		t.Fatalf("unknown database: %d", w.Code)
	}
	w = do(t, h, "GET", "/api/geoip", "", "secret", lan)
	var list geoResponse
	json.Unmarshal(w.Body.Bytes(), &list)
	if len(list.Databases) != len(cfg.GeoIP.Databases) || !list.Demo {
		t.Fatalf("list: %s", w.Body)
	}
	w = do(t, h, "GET", "/api/catalog", "", "secret", lan)
	if !strings.Contains(w.Body.String(), `"geoip":[{"id":"dbip"`) {
		t.Fatalf("catalog: %s", w.Body)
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
	d := demo.New(cfg)
	h := (&Server{D: d, Token: "secret"}).Handler()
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
	result, err := d.LookupGeo(netip.MustParseAddr("77.88.8.8"), "local")
	if err != nil || result.Country != "RU" {
		t.Fatalf("local lookup: %+v, %v", result, err)
	}

	draft := d.Config()
	draft.Connections[1].Disabled = false
	if err := d.Apply(context.Background(), draft); err != nil {
		t.Fatal(err)
	}
	if info := d.GeoDatabases()[0]; !info.Present || !info.Loaded {
		t.Fatalf("remote source after applying an available carrier: %+v", info)
	}
}
