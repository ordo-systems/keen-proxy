package daemon

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestConfigChangesFirewallBackend(t *testing.T) {
	for _, tc := range []struct {
		name, from, to, want string
	}{
		{"explicit default", "", "iptables", "no changes"},
		{"implicit default", "iptables", "", "no changes"},
		{"native migration", "", "nftables", "firewall backend: iptables → nftables"},
		{"legacy migration", "nftables", "", "firewall backend: nftables → iptables"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := &model.Config{Firewall: model.Firewall{Backend: tc.from}}
			next := &model.Config{Firewall: model.Firewall{Backend: tc.to}}
			if details := configChanges(prev, next); details != tc.want {
				t.Errorf("audit summary = %q, want %q", details, tc.want)
			}
		})
	}
}

func TestConfigChangesInterceptionBypass(t *testing.T) {
	cfg := &model.Config{InterceptionBypass: []model.InterceptionBypass{{
		Name: "Directory", Enabled: true, Sources: []string{"192.168.7.10"},
		Destinations: []string{"203.0.113.8"}, Protocols: []string{"tcp"},
	}}}
	next := &model.Config{InterceptionBypass: cfg.Clone().InterceptionBypass}
	next.InterceptionBypass[0].Enabled = false
	if got := configChanges(cfg, next); got != "interception bypass changed" {
		t.Fatalf("audit summary = %q", got)
	}
}
