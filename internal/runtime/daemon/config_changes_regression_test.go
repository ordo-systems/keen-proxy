package daemon

import (
	"reflect"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestConfigChangesRegressionOrderedSummary(t *testing.T) {
	fixture := func() (*model.Config, *model.Config) {
		budget := model.MemoryLimitMiB(256)
		before := &model.Config{
			Connections:   []model.Connection{{Link: "trojan://synthetic-old-secret@old.example.invalid"}},
			Subscriptions: []model.Subscription{{URL: "https://feed.example.invalid/old-credential"}},
			Groups:        []model.Group{{Entries: []string{"old-group.example.invalid"}}},
			Networks:      []model.Network{{CIDR: "198.51.100.0/25"}, {CIDR: "198.51.100.128/25"}},
			Clients:       []model.Client{{MAC: "02:00:00:00:00:01"}},
			NDMSPolicy:    "old-synthetic-policy",
			LAN: model.LAN{
				Interface: "old-ingress", WAN: "old-uplink",
				ConfirmedLANs: map[string]string{
					"keep": "keep-fingerprint", "rotate-1": "old-fingerprint-1", "rotate-2": "old-fingerprint-2",
					"gone-1": "gone-fingerprint-1", "gone-2": "gone-fingerprint-2", "gone-3": "gone-fingerprint-3",
				},
			},
		}
		after := &model.Config{
			Connections: []model.Connection{
				{Link: "trojan://synthetic-new-secret@new.example.invalid"},
				{Outbound: map[string]any{"password": "synthetic-outbound-secret"}},
			},
			Subscriptions:         []model.Subscription{{URL: "https://feed.example.invalid/new-credential"}},
			Groups:                []model.Group{{Entries: []string{"new-group.example.invalid"}}},
			Networks:              []model.Network{{CIDR: "198.51.100.0/24"}},
			Clients:               []model.Client{{MAC: "02:00:00:00:00:02"}},
			NDMSPolicy:            "new-synthetic-policy",
			NDMSInheritUnassigned: true,
			LAN: model.LAN{
				Interface: "new-ingress", WAN: "new-uplink", AdditionalWANs: []string{"backup-uplink"}, StrictIngress: true,
				ConfirmedLANs: map[string]string{
					"keep": "keep-fingerprint", "rotate-1": "new-fingerprint-1", "rotate-2": "new-fingerprint-2",
					"added": "added-fingerprint",
				},
			},
			DNS:                model.DNS{Upstreams: []string{"https://resolver.example.invalid/private-path"}},
			Intercept:          model.Intercept{TCPPort: 10500},
			InterceptionBypass: []model.InterceptionBypass{{Name: "synthetic-bypass"}},
			Firewall:           model.Firewall{Backend: "nftables"},
			API: model.API{
				TokenFile: "/synthetic/token-path", NoTokenFrom: []string{"203.0.113.0/25", "192.0.2.0/24"},
			},
			GeoIP: model.GeoIP{
				DownloadVia: "synthetic-download-route",
				Databases:   []model.GeoIPDatabase{{URL: "https://database.example.invalid/private-path"}},
			},
			System: model.System{LogLevel: "error", MemoryLimitMiB: &budget},
		}
		return before, after
	}
	before, after := fixture()
	wantBefore, wantAfter := fixture()
	for _, tc := range []struct {
		name        string
		before, cfg *model.Config
		want        string
	}{
		{"apply", before, after,
			"connections: 1 → 2; subscriptions changed; groups changed; networks: 2 → 1; devices changed; " +
				"NDMS policy selection changed; NDMS subnet inheritance enabled; LAN interfaces changed; " +
				"primary WAN exclusion changed; additional WAN exclusions changed; strict ingress enabled; " +
				"LAN confirmations: 1 granted, 2 changed, 3 revoked; DNS changed; interception changed; interception bypass changed; " +
				"firewall backend: iptables → nftables; tokenless login from 203.0.113.0/25, 192.0.2.0/24; " +
				"country database changed; IP database download route changed; journal file log level changed; memory limit: 256 MiB"},
		{"revert", after, before,
			"connections: 2 → 1; subscriptions changed; groups changed; networks: 1 → 2; devices changed; " +
				"NDMS policy selection changed; NDMS subnet inheritance disabled; LAN interfaces changed; " +
				"primary WAN exclusion changed; additional WAN exclusions changed; strict ingress disabled; " +
				"LAN confirmations: 3 granted, 2 changed, 1 revoked; DNS changed; interception changed; interception bypass changed; " +
				"firewall backend: nftables → iptables; tokenless login disabled; " +
				"country database changed; IP database download route changed; journal file log level changed; memory limit cleared"},
		{"first start", nil, after,
			"first start; primary WAN exclusion changed; additional WAN exclusions changed; strict ingress enabled; " +
				"LAN confirmations: 4 granted, 0 changed, 0 revoked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Exact equality also rules out publishing any synthetic private values.
			if got := configChanges(tc.before, tc.cfg); got != tc.want {
				t.Errorf("audit summary = %q, want %q", got, tc.want)
			}
			if !reflect.DeepEqual(before, wantBefore) || !reflect.DeepEqual(after, wantAfter) {
				t.Fatal("summarizing configuration changed an input")
			}
		})
	}
}

func TestConfigChangesRegressionComparisonBoundaries(t *testing.T) {
	budget, equalBudget, smallerBudget := model.MemoryLimitMiB(256), model.MemoryLimitMiB(256), model.MemoryLimitMiB(192)
	for _, tc := range []struct {
		name        string
		before, cfg model.Config
		want        string
	}{
		{"equivalent effective values",
			model.Config{Subscriptions: []model.Subscription{{ID: "feed"}}, System: model.System{MemoryLimitMiB: &budget}},
			model.Config{
				Subscriptions: []model.Subscription{{ID: "feed", ManualBackups: []string{}}},
				NDMSProfiles:  []model.NDMSProfile{},
				LAN:           model.LAN{AdditionalInterfaces: []string{}, AdditionalWANs: []string{}, ConfirmedLANs: map[string]string{}},
				Firewall:      model.Firewall{Backend: "iptables"},
				GeoIP:         model.GeoIP{DownloadVia: "direct", Databases: []model.GeoIPDatabase{}},
				System:        model.System{LogLevel: "info", MemoryLimitMiB: &equalBudget},
				Revision:      "ignored-revision",
			}, "no changes"},
		{"empty ordinary collection and explicit empty allowlist", model.Config{},
			model.Config{Connections: []model.Connection{}, API: model.API{NoTokenFrom: []string{}}},
			"connections changed; tokenless login disabled"},
		{"profile-only change", model.Config{}, model.Config{NDMSProfiles: []model.NDMSProfile{{ID: "synthetic-profile"}}},
			"NDMS policy selection changed"},
		{"additional ingress-only change", model.Config{}, model.Config{LAN: model.LAN{AdditionalInterfaces: []string{"synthetic-ingress"}}},
			"LAN interfaces changed"},
		{"one grant and one rotation",
			model.Config{LAN: model.LAN{ConfirmedLANs: map[string]string{"rotate": "old-fingerprint"}}},
			model.Config{LAN: model.LAN{ConfirmedLANs: map[string]string{"rotate": "new-fingerprint", "grant": "granted-fingerprint"}}},
			"LAN confirmations: 1 granted, 1 changed, 0 revoked"},
		{"memory budget replacement", model.Config{System: model.System{MemoryLimitMiB: &budget}},
			model.Config{System: model.System{MemoryLimitMiB: &smallerBudget}}, "memory limit: 256 → 192 MiB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := configChanges(&tc.before, &tc.cfg); got != tc.want {
				t.Errorf("audit summary = %q, want %q", got, tc.want)
			}
		})
	}
}
