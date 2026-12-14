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

func TestConfigChangesJournalLevel(t *testing.T) {
	for _, tc := range []struct {
		name, from, to, want string
	}{
		{"explicit default", "", "info", "no changes"},
		{"implicit default", "info", "", "no changes"},
		{"changed threshold", "", "error", "journal file log level changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := &model.Config{System: model.System{LogLevel: tc.from}}
			next := &model.Config{System: model.System{LogLevel: tc.to}}
			if details := configChanges(prev, next); details != tc.want {
				t.Errorf("audit summary = %q, want %q", details, tc.want)
			}
		})
	}
}
