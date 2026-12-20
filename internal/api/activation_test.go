package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/require"
)

func TestDemoDisabledConnectionIsUnavailable(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{{ID: "off", Type: model.ConnTrustTunnel, Disabled: true, Fallback: "reserve"}, {ID: "reserve", Type: model.ConnLink, Link: "socks5://203.0.113.2:1080"}}}
	d := demo.New(cfg)
	st := d.Status(context.Background())
	require.False(t, st.Health["off"].OK, "dishonest demo status: %+v", st)
	require.Equal(t, "connection is disabled", st.Health["off"].Error, "dishonest demo status: %+v", st)
	require.Equal(t, "reserve", st.Failover["off"].Active, "dishonest demo status: %+v", st)
	report, err := d.DiagnosticChecks(context.Background(), "off")
	require.ErrorIs(t, err, daemon.ErrDiagnosticConnection, "disabled diagnostic: %+v %v", report, err)
	require.Empty(t, report.Results, "disabled diagnostic: %+v %v", report, err)
	for _, o := range d.Stats(false).Outbounds {
		require.NotEqual(t, "off", o.Tag, "disabled profile has traffic")
	}
	allOff := cfg.Clone()
	allOff.Connections[1].Disabled = true
	st = demo.New(allOff).Status(context.Background())
	require.Equal(t, model.TargetBlock, st.Failover["off"].Active, "all-off demo = %+v", st.Failover)
}

func TestDemoDNSDisabledPolicy(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{{ID: "off", Type: model.ConnLink, Link: "socks5://203.0.113.1:1080", Disabled: true}}}
	cfg.Defaults()
	cfg.DNS.Route, cfg.DNS.Connection, cfg.DNS.Failure = "connection", "off", "strict"
	cfg.DNS.Upstreams = []string{"https://1.1.1.1/dns-query"}
	d := demo.New(cfg)
	check, err := d.CheckDNS(context.Background(), cfg)
	require.NoError(t, err, "strict demo DNS: %+v", check)
	require.True(t, check.Demo, "strict demo DNS: %+v", check)
	require.Equal(t, "unavailable", check.Route, "strict demo DNS: %+v", check)
	require.Equal(t, dns.RcodeServerFailure, check.RCode, "strict demo DNS: %+v", check)
	directCfg := cfg.Clone()
	directCfg.DNS.Failure = "direct"
	check, err = d.CheckDNS(context.Background(), directCfg)
	require.NoError(t, err, "direct demo DNS: %+v", check)
	require.Equal(t, "direct-fallback", check.Route, "direct demo DNS: %+v", check)
	require.NotEmpty(t, check.Error, "direct demo DNS: %+v", check)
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
	require.NoError(t, err, "strict demo DNS with disabled AWG: %+v", check)
	require.Equal(t, "unavailable", check.Route, "strict demo DNS with disabled AWG: %+v", check)
	require.Equal(t, dns.RcodeServerFailure, check.RCode, "strict demo DNS with disabled AWG: %+v", check)
	report, err := d.DiagnosticChecks(ctx, "vless")
	require.ErrorIs(t, err, daemon.ErrDiagnosticConnection, "detoured diagnostics: %+v %v", report, err)
	require.Empty(t, report.Results, "detoured diagnostics: %+v %v", report, err)
	for _, outbound := range d.Stats(true).Outbounds {
		if outbound.Tag == "vless" {
			require.Zero(t, outbound.Down, "demo generated traffic through an unavailable detour")
			require.Zero(t, outbound.Up, "demo generated traffic through an unavailable detour")
			require.Zero(t, outbound.Active, "demo generated traffic through an unavailable detour")
		}
	}
	withFallback := cfg.Clone()
	withFallback.Connections[0].Fallback = "reserve"
	d = demo.New(withFallback)
	check, err = d.CheckDNS(ctx, withFallback)
	require.NoError(t, err, "strict demo DNS through VLESS fallback: %+v", check)
	require.Equal(t, dns.RcodeSuccess, check.RCode, "strict demo DNS through VLESS fallback: %+v", check)
	st := d.Status(ctx)
	require.False(t, st.Health["vless"].OK, "detoured demo status: %+v", st)
	require.Equal(t, "reserve", st.Failover["vless"].Active, "detoured demo status: %+v", st)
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
		require.NoError(t, err)
		res := do(t, h, http.MethodPost, "/api/dns/check", string(raw), s.Token, lan)
		return res.Code, res.Body.String()
	}
	status, body := send()
	require.Equal(t, http.StatusOK, status, "unchanged raw profile: body %s", body)
	draft.Connections[0].Outbound["server_port"] = 1081
	status, body = send()
	require.Equal(t, http.StatusBadRequest, status, "unapplied raw profile: body %s", body)
	require.Contains(t, body, "Apply connection changes first", "unapplied raw profile: body %s", body)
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
	require.NoError(t, err)
	require.NotContains(t, string(raw), private, "anonymous support projection leaked inactive metadata")
	require.NotContains(t, string(raw), historical, "anonymous support projection leaked inactive metadata")
	w := do(t, s.Handler(), "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "redacted YAML: %s", w.Body)
	require.NotContains(t, w.Body.String(), historical, "redacted YAML leaked historical activation metadata: %s", w.Body)
	require.NotContains(t, w.Body.String(), "disabled_entries", "redacted YAML leaked historical activation metadata: %s", w.Body)
	require.Contains(t, w.Body.String(), private, "credential redaction unexpectedly removed existing policy data")
	w = do(t, s.Handler(), "GET", "/api/config/yaml", "", "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "restorable backup lost inactive metadata")
	require.Contains(t, w.Body.String(), private, "restorable backup lost inactive metadata")
	require.Contains(t, w.Body.String(), historical, "restorable backup lost inactive metadata")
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
			require.Equal(t, http.StatusOK, w.Code, "hosts status: %s", w.Body)
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
			require.Equal(t, "[]", string(response.Hosts), "empty host list must render as an array: %s", w.Body)
			require.Zero(t, response.Total, "empty host list must render as an array: %s", w.Body)
		})
	}
}
