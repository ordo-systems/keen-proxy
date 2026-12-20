package daemon

import (
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigChangesLANConsentAndWANExclusions(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	before := &model.Config{LAN: model.LAN{
		WAN: "private-old-wan", AdditionalWANs: []string{"private-old-backup"},
		ConfirmedLANs: map[string]string{"private-revoked": a, "private-replaced": a, "private-unchanged": b},
	}}
	after := &model.Config{LAN: model.LAN{
		WAN: "private-new-wan", AdditionalWANs: []string{"private-new-backup"},
		StrictIngress: true, ConfirmedLANs: map[string]string{"private-added": a, "private-replaced": b, "private-unchanged": b},
	}}
	want := "primary WAN exclusion changed; additional WAN exclusions changed; strict ingress enabled; LAN confirmations: 1 granted, 1 changed, 1 revoked"
	require.Equal(t, want, configChanges(before, after), "audit summary")
	same := *after
	same.LAN = after.Clone().LAN
	require.Equal(t, "no changes", configChanges(after, &same), "unchanged consent and WAN exclusions")
	require.Equal(t, "first start; LAN confirmations: 1 granted, 0 changed, 0 revoked", configChanges(nil, &model.Config{LAN: model.LAN{
		ConfirmedLANs: map[string]string{"private-added": a},
	}}), "initial confirmation")
	require.Equal(t, "no changes", configChanges(&model.Config{}, &model.Config{LAN: model.LAN{
		ConfirmedLANs: map[string]string{}, AdditionalWANs: []string{},
	}}), "empty consent and WAN exclusions")
}

func TestConfigChangesSubscriptionOrder(t *testing.T) {
	before := &model.Config{}
	after := &model.Config{Subscriptions: []model.Subscription{}}
	require.Equal(t, "no changes", configChanges(before, after), "empty subscriptions")
	before.Subscriptions = []model.Subscription{{ManualBackups: []string{"a", "b"}}}
	after.Subscriptions = []model.Subscription{{ManualBackups: []string{"b", "a"}}}
	require.Equal(t, "subscriptions changed", configChanges(before, after), "reorder")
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
			assert.Equal(t, tc.want, configChanges(prev, next), "audit summary")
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
			assert.Equal(t, tc.want, configChanges(prev, next), "audit summary")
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
	require.Equal(t, "interception bypass changed", configChanges(cfg, next), "audit summary")
}
