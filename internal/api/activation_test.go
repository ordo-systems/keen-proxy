package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
)

func TestDemoDisabledConnectionIsUnavailable(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{{ID: "off", Type: model.ConnTrustTunnel, Disabled: true, Fallback: "reserve"}, {ID: "reserve", Type: model.ConnLink, Link: "socks5://203.0.113.2:1080"}}}
	d := demo.New(cfg)
	st := d.Status(context.Background())
	if st.Health["off"].OK || st.Health["off"].Error != "connection is disabled" || st.Failover["off"].Active != "reserve" {
		t.Fatalf("dishonest demo status: %+v", st)
	}
	if report, err := d.DiagnosticChecks(context.Background(), "off"); !errors.Is(err, daemon.ErrDiagnosticConnection) || len(report.Results) != 0 {
		t.Fatalf("disabled diagnostic: %+v %v", report, err)
	}
	for _, o := range d.Stats(false).Outbounds {
		if o.Tag == "off" {
			t.Fatal("disabled profile has traffic")
		}
	}
	allOff := cfg.Clone()
	allOff.Connections[1].Disabled = true
	if st = demo.New(allOff).Status(context.Background()); st.Failover["off"].Active != model.TargetBlock {
		t.Fatalf("all-off demo = %+v", st.Failover)
	}
}

func TestDemoDNSDisabledPolicy(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{{ID: "off", Type: model.ConnLink, Link: "socks5://203.0.113.1:1080", Disabled: true}}}
	cfg.Defaults()
	cfg.DNS.Route, cfg.DNS.Connection, cfg.DNS.Failure = "connection", "off", "strict"
	cfg.DNS.Upstreams = []string{"https://1.1.1.1/dns-query"}
	d := demo.New(cfg)
	check, err := d.CheckDNS(context.Background(), cfg)
	if err != nil || !check.Demo || check.Route != "unavailable" || check.RCode != dns.RcodeServerFailure {
		t.Fatalf("strict demo DNS: %+v %v", check, err)
	}
	directCfg := cfg.Clone()
	directCfg.DNS.Failure = "direct"
	check, err = d.CheckDNS(context.Background(), directCfg)
	if err != nil || check.Route != "direct-fallback" || check.Error == "" {
		t.Fatalf("direct demo DNS: %+v %v", check, err)
	}
}

func TestDemoDNSDisabledDetourCarrier(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{
		{ID: "vless", Type: model.ConnLink, Link: "vless://11111111-2222-3333-4444-555555555555@192.0.2.44:443", Detour: "carrier"},
		{ID: "carrier", Type: model.ConnAmneziaWG, Disabled: true, Fallback: model.TargetDirect, AmneziaWG: `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.13.77.2/32
Jc = 0
[Peer]
PublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
Endpoint = 192.0.2.7:51820
`},
		{ID: "reserve", Type: model.ConnLink, Link: "socks5://203.0.113.2:1080"},
	}}
	cfg.Defaults()
	cfg.DNS.Route, cfg.DNS.Connection, cfg.DNS.Failure = "connection", "vless", "strict"
	cfg.DNS.Upstreams = []string{"https://1.1.1.1/dns-query"}
	d := demo.New(cfg)
	ctx := context.Background()
	check, err := d.CheckDNS(ctx, cfg)
	if err != nil || check.Route != "unavailable" || check.RCode != dns.RcodeServerFailure {
		t.Fatalf("strict demo DNS with disabled AWG: %+v %v", check, err)
	}
	if report, err := d.DiagnosticChecks(ctx, "vless"); !errors.Is(err, daemon.ErrDiagnosticConnection) || len(report.Results) != 0 {
		t.Fatalf("detoured diagnostics: %+v %v", report, err)
	}
	for _, outbound := range d.Stats(true).Outbounds {
		if outbound.Tag == "vless" && (outbound.Down != 0 || outbound.Up != 0 || outbound.Active != 0) {
			t.Fatal("demo generated traffic through an unavailable detour")
		}
	}
	withFallback := cfg.Clone()
	withFallback.Connections[0].Fallback = "reserve"
	d = demo.New(withFallback)
	check, err = d.CheckDNS(ctx, withFallback)
	if err != nil || check.RCode != dns.RcodeSuccess {
		t.Fatalf("strict demo DNS through VLESS fallback: %+v %v", check, err)
	}
	st := d.Status(ctx)
	if st.Health["vless"].OK || st.Failover["vless"].Active != "reserve" {
		t.Fatalf("detoured demo status: %+v", st)
	}
}

func TestDNSCheckAcceptsAppliedRawProfile(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{{
		ID: "dns-tunnel", Type: model.ConnSingBox,
		Outbound: map[string]any{"type": "socks", "server": "203.0.113.4", "server_port": 1080},
	}}}
	cfg.Defaults()
	d := demo.New(cfg)
	s := &Server{D: d, Token: "test-token"}
	h := s.Handler()
	draft := d.Config()
	draft.DNS.Route, draft.DNS.Connection, draft.DNS.Failure = "connection", "dns-tunnel", "strict"
	draft.DNS.Upstreams = []string{"https://1.1.1.1/dns-query"}
	send := func() (int, string) {
		t.Helper()
		raw, err := json.Marshal(draft)
		if err != nil {
			t.Fatal(err)
		}
		res := do(t, h, http.MethodPost, "/api/dns/check", string(raw), s.Token, lan)
		return res.Code, res.Body.String()
	}
	if status, body := send(); status != http.StatusOK {
		t.Fatalf("unchanged raw profile: status %d, body %s", status, body)
	}
	draft.Connections[0].Outbound["server_port"] = 1081
	if status, body := send(); status != http.StatusBadRequest || !strings.Contains(body, "Apply connection changes first") {
		t.Fatalf("unapplied raw profile: status %d, body %s", status, body)
	}
}

func TestSupportExportsKeepActivationMetadataPrivate(t *testing.T) {
	const private = "private-disabled-activation.example"
	const historical = "historical-disabled-activation.example"
	s, fake := newServer()
	fake.cfg.Groups = []model.Group{{
		Name: "rules", Target: model.TargetDirect,
		Entries: []string{private}, DisabledEntries: []string{private, historical},
		Preset: &model.Preset{ID: "saved", Base: []string{private}},
	}}
	raw, err := json.Marshal(supportConfig(fake.cfg, func(kind, value string) string { return kind + "-alias" }))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), private) || strings.Contains(string(raw), historical) {
		t.Fatal("anonymous support projection leaked inactive metadata")
	}
	w := do(t, s.Handler(), "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	if w.Code != 200 || strings.Contains(w.Body.String(), historical) || strings.Contains(w.Body.String(), "disabled_entries") {
		t.Fatalf("redacted YAML leaked historical activation metadata: %s", w.Body)
	}
	if !strings.Contains(w.Body.String(), private) {
		t.Fatal("credential redaction unexpectedly removed existing policy data")
	}
	w = do(t, s.Handler(), "GET", "/api/config/yaml", "", "secret", lan)
	if w.Code != 200 || !strings.Contains(w.Body.String(), private) || !strings.Contains(w.Body.String(), historical) {
		t.Fatal("restorable backup lost inactive metadata")
	}
}

func TestEmptyHostsResponseIsArray(t *testing.T) {
	s, _ := newServer()
	s.D = demo.New(&model.Config{
		Connections: []model.Connection{{ID: "off", Disabled: true}, {ID: "on"}},
		Groups:      []model.Group{{Target: "on", Entries: []string{"example.com"}}},
	})
	for _, path := range []string{"/api/stats/hosts?tag=off", "/api/stats/hosts?tag=on&q=missing.invalid"} {
		t.Run(path, func(t *testing.T) {
			w := do(t, s.Handler(), "GET", path, "", "secret", lan)
			var response struct {
				Hosts json.RawMessage `json:"hosts"`
				Total int             `json:"total"`
			}
			if w.Code != 200 {
				t.Fatalf("hosts status = %d: %s", w.Code, w.Body)
			}
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if string(response.Hosts) != "[]" || response.Total != 0 {
				t.Fatalf("empty host list must render as an array: %s", w.Body)
			}
		})
	}
}
