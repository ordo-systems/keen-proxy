package daemon

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestConfigChangesSubscriptionOrder(t *testing.T) {
	before := &model.Config{}
	after := &model.Config{Subscriptions: []model.Subscription{}}
	if got := configChanges(before, after); got != "no changes" {
		t.Fatalf("empty subscriptions reported as %q", got)
	}
	before.Subscriptions = []model.Subscription{{ManualBackups: []string{"a", "b"}}}
	after.Subscriptions = []model.Subscription{{ManualBackups: []string{"b", "a"}}}
	if got := configChanges(before, after); got != "subscriptions changed" {
		t.Fatalf("reorder reported as %q", got)
	}
}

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
