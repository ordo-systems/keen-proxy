package model

import (
	"encoding/json"
	"strings"
	"testing"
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
			if err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Fatalf("want error containing %q, got %v", tt.wantError, err)
			}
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
			if !tt.wantError && err != nil {
				t.Fatal(err)
			}
			if tt.wantError && (err == nil || !strings.Contains(err.Error(), "dns.listen:")) {
				t.Fatalf("want DNS listen validation error, got %v", err)
			}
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
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.Clone().Firewall.Backend; got != tt.backend {
				t.Fatalf("backend after YAML clone = %q, want %q", got, tt.backend)
			}
			raw, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			var wire struct {
				Firewall *struct {
					Backend string `json:"backend"`
				} `json:"firewall"`
			}
			if err := json.Unmarshal(raw, &wire); err != nil {
				t.Fatal(err)
			}
			if tt.backend == "" {
				if wire.Firewall != nil {
					t.Fatal("default backend should not add a firewall section to JSON")
				}
			} else if wire.Firewall == nil || wire.Firewall.Backend != tt.backend {
				t.Fatalf("JSON missing firewall.backend %q", tt.backend)
			}
			var roundTrip Config
			if err := json.Unmarshal(raw, &roundTrip); err != nil {
				t.Fatal(err)
			}
			if got := roundTrip.Firewall.Backend; got != tt.backend {
				t.Fatalf("backend after JSON round trip = %q, want %q", got, tt.backend)
			}
		})
	}
}
