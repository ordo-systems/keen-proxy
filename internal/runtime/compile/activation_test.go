package compile

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestActivationFallbackRouting(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		primaryOff, reserveOff bool
		last                   string
		want                   []string
	}{
		{"disabled primary", true, false, "", []string{"reserve"}},
		{"disabled intermediate", false, true, "direct", []string{"primary", "direct"}},
		{"all disabled", true, true, "", []string{"block"}},
		{"explicit direct", true, true, "direct", []string{"direct"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &model.Config{
				Connections: []model.Connection{
					{ID: "primary", Type: model.ConnLink, Link: "socks5://203.0.113.1:1080", Disabled: tc.primaryOff, Fallback: "reserve"},
					{ID: "reserve", Type: model.ConnLink, Link: "socks5://203.0.113.2:1080", Disabled: tc.reserveOff, Fallback: tc.last},
				},
				Groups:   []model.Group{{Target: "primary", Entries: []string{"example.com"}}},
				Networks: []model.Network{{CIDR: "192.0.2.0/24", Mode: model.ModeFull, Target: "primary"}},
				Clients:  []model.Client{{MAC: "aa:bb:cc:dd:ee:01", IP: "192.0.2.2", Mode: model.ModeFull, Target: "primary"}},
			}
			cfg.Defaults()
			out, err := Compile(Input{Config: cfg})
			require.NoError(t, err)
			require.NotEmpty(t, out.Failover)
			assert.Equal(t, tc.want, out.Failover[0].Chain)
			var parsed struct {
				Outbounds []struct {
					Tag, Default string
				}
				Route struct{ Rules []map[string]any }
			}
			require.NoError(t, json.Unmarshal(out.SingBox, &parsed))
			for _, o := range parsed.Outbounds {
				if o.Tag == "failover-primary" {
					assert.Equal(t, tc.want[0], o.Default)
				}
			}
			assert.Contains(t, string(out.SingBox), `"outbound": "failover-primary"`, "reference disappeared")
		})
	}
}

func TestActivationEntriesAndEmptyGeo(t *testing.T) {
	cfg := &model.Config{Groups: []model.Group{
		{Target: "direct", Entries: []string{"EXAMPLE.COM", "192.0.2.0/24", "active.example"}, DisabledEntries: []string{"*.example.com", "192.0.2.1/24"}},
		{Target: "block", Countries: []string{" ru "}, Categories: []string{" telegram "}, DisabledCountries: []string{"Ru"}, DisabledCategories: []string{"TELEGRAM"}, Except: true},
	}}
	cfg.Defaults()
	out, err := Compile(Input{Config: cfg})
	require.NoError(t, err)
	assert.Empty(t, out.Countries, "inactive geo compiled")
	assert.Empty(t, out.Categories, "inactive geo compiled")
	assert.Equal(t, []string{"active.example"}, DomainNames(cfg))
	assert.NotContains(t, string(out.SingBox), `"outbound": "block"`, "empty inverted geo rule still blocks traffic")
	assert.NotContains(t, string(out.SingBox), `"192.0.2.0/24"`, "disabled network prefix remains in routing")
	sets := DNSRuleSets(cfg, map[string][]string{"example.com": {"198.51.100.1"}, "active.example": {"198.51.100.2"}})
	for _, raw := range sets {
		assert.NotContains(t, string(raw), "198.51.100.1", "disabled domain leaked into DNS routing")
	}
}

func TestDisabledProtocolPayloadIsNotCompiled(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{
		{ID: "tt", Type: model.ConnTrustTunnel, Disabled: true},
		{ID: "wg", Type: model.ConnWireGuard, Disabled: true},
		{ID: "link", Type: model.ConnLink, Link: "invalid", Disabled: true},
	}}
	cfg.Defaults()
	out, err := Compile(Input{Config: cfg})
	require.NoError(t, err)
	assert.Empty(t, out.ServerHosts, "disabled runtime dependency created")
	var emitted struct {
		Outbounds []map[string]any `json:"outbounds"`
		Endpoints []map[string]any `json:"endpoints"`
	}
	require.NoError(t, json.Unmarshal(out.SingBox, &emitted))
	assert.Empty(t, emitted.Endpoints, "disabled endpoint was compiled")
	for _, outbound := range emitted.Outbounds {
		assert.NotEqual(t, "trusttunnel", outbound["type"], "disabled TrustTunnel outbound was compiled: %+v", outbound)
	}
}
