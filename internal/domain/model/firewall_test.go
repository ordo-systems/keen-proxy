package model

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFirewallBackendValidation(t *testing.T) {
	for _, tt := range []struct {
		name, raw, wantError string
	}{
		{name: "unknown", raw: "firewall: {backend: iptables-nft}", wantError: "firewall.backend:"},
		{
			name: "native with FakeIP",
			raw: `firewall: {backend: nftables}
intercept: {mode: tproxy}
groups: [{name: Selected, target: direct, fake_ip: true, entries: [example.org]}]
`,
			wantError: "fake_ip: cannot be combined with firewall.backend nftables",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.raw))
			require.ErrorContains(t, err, tt.wantError)
		})
	}
}

func TestFirewallBackendDNSListenPort(t *testing.T) {
	for _, tt := range []struct {
		name, raw string
		wantError bool
	}{
		{name: "default backend allows zero", raw: "dns: {listen: '0.0.0.0:0'}"},
		{name: "iptables allows zero", raw: "firewall: {backend: iptables}\ndns: {listen: '0.0.0.0:0'}"},
		{name: "nftables requires fixed port", raw: "firewall: {backend: nftables}\ndns: {listen: '0.0.0.0:0'}", wantError: true},
		{name: "nftables accepts fixed port", raw: "firewall: {backend: nftables}\ndns: {listen: '0.0.0.0:1053'}"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.raw))
			if tt.wantError {
				require.ErrorContains(t, err, "dns.listen:")
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestFirewallBackendRoundTrip(t *testing.T) {
	for _, tt := range []struct {
		name, raw, backend string
	}{
		{name: "omitted", raw: "schema_version: 1"},
		{name: "empty", raw: `firewall: {backend: ""}`},
		{name: "legacy", raw: "firewall: {backend: iptables}", backend: "iptables"},
		{name: "native", raw: "firewall: {backend: nftables}", backend: "nftables"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Parse([]byte(tt.raw))
			require.NoError(t, err)
			require.Equal(t, tt.backend, cfg.Clone().Firewall.Backend, "backend after YAML clone")
			raw, err := json.Marshal(cfg)
			require.NoError(t, err)
			var wire struct {
				Firewall *struct {
					Backend string `json:"backend"`
				} `json:"firewall"`
			}
			require.NoError(t, json.Unmarshal(raw, &wire))
			if tt.backend == "" {
				require.Nil(t, wire.Firewall, "default backend should not add a firewall section to JSON")
			} else {
				require.NotNil(t, wire.Firewall, "JSON missing firewall.backend %q", tt.backend)
				require.Equal(t, tt.backend, wire.Firewall.Backend, "JSON firewall.backend")
			}
			var roundTrip Config
			require.NoError(t, json.Unmarshal(raw, &roundTrip))
			require.Equal(t, tt.backend, roundTrip.Firewall.Backend, "backend after JSON round trip")
		})
	}
}
