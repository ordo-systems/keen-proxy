package daemon

import (
	"reflect"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestDNSRouteMatchesRegression(t *testing.T) {
	chain := func() *model.Config {
		return &model.Config{
			DNS: model.DNS{Route: "connection", Connection: "primary"},
			Connections: []model.Connection{
				{ID: "primary", Name: "Primary", Fallback: "backup", Outbound: map[string]any{"server_port": 8443}},
				{ID: "backup", Name: "Backup", Fallback: model.TargetDirect, Detour: "carrier"},
				{ID: "carrier", Name: "Carrier", Fallback: "unrelated"},
				{ID: "unrelated", Name: "Unrelated"},
			},
		}
	}
	feed := func() *model.Config {
		cfg := chain()
		cfg.DNS.Connection = "feed"
		cfg.Subscriptions = []model.Subscription{{
			ID: "feed", Name: "Feed", URL: "https://feed.invalid/list",
			Mode: model.SubscriptionManual, Selected: "primary", ManualBackups: []string{"backup", "reserve"},
		}}
		cfg.Connections[0].Subscription, cfg.Connections[0].Fallback = "feed", ""
		cfg.Connections[1].Subscription, cfg.Connections[1].Fallback = "feed", ""
		cfg.Connections[1].Disabled = true
		cfg.Connections = append(cfg.Connections, model.Connection{ID: "reserve", Subscription: "feed"})
		return cfg
	}
	type edit func(*model.Config)
	type routeCase struct {
		name           string
		applied, draft edit
		match          bool
	}
	for _, suite := range []struct {
		name  string
		setup func() *model.Config
		cases []routeCase
	}{
		{"chain", chain, []routeCase{
			{"unchanged including direct", nil, nil, true},
			{"presentation renames", nil, func(c *model.Config) {
				c.Connections[0].Name, c.Connections[1].Name, c.Connections[2].Name = "A", "B", "C"
			}, true},
			{"raw number types and omitted empty endpoint", nil, func(c *model.Config) {
				c.Connections[0].Outbound["server_port"] = float64(8443)
				c.Connections[0].Endpoint = map[string]any{}
			}, true},
			{"raw number values", nil, func(c *model.Config) { c.Connections[0].Outbound["server_port"] = 8444 }, false},
			{"connection changed", nil, func(c *model.Config) { c.Connections[0].Disabled = true }, false},
			{"backup changed", nil, func(c *model.Config) { c.Connections[1].Disabled = true }, false},
			{"fallback edge changed", nil, func(c *model.Config) { c.Connections[0].Fallback = "" }, false},
			{"missing applied backup", func(c *model.Config) { c.Connections[1].ID = "missing" }, nil, false},
			{"missing draft backup", nil, func(c *model.Config) { c.Connections[1].ID = "missing" }, false},
			{"carrier changed", nil, func(c *model.Config) { c.Connections[2].Disabled = true }, false},
			{"exact carrier edge changed", nil, func(c *model.Config) { c.Connections[1].Detour = "unrelated" }, false},
			{"missing applied carrier", func(c *model.Config) { c.Connections[2].ID = "missing" }, nil, false},
			{"carrier fallback edge is still profile data", nil, func(c *model.Config) { c.Connections[2].Fallback = "" }, false},
			{"carrier fallback profile is not followed", nil, func(c *model.Config) { c.Connections[3].Disabled = true }, true},
			{"profile order does not change a chain", nil, func(c *model.Config) {
				c.Connections[0], c.Connections[1] = c.Connections[1], c.Connections[0]
			}, true},
			{"unrelated feed is ignored", nil, func(c *model.Config) {
				c.Subscriptions = []model.Subscription{{ID: "other", URL: "https://other.invalid/list"}}
				c.Connections[3].Subscription = "other"
			}, true},
			{"draft replaces chain with feed", nil, func(c *model.Config) {
				c.Subscriptions = []model.Subscription{{ID: "primary"}}
			}, false},
			{"applied feed replaced with chain", func(c *model.Config) {
				c.Subscriptions = []model.Subscription{{ID: "primary"}}
			}, nil, false},
		}},
		{"feed", feed, []routeCase{
			{"unchanged", nil, nil, true},
			{"metadata not part of equality", nil, func(c *model.Config) {
				s := &c.Subscriptions[0]
				s.Name, s.SendHWID, s.UserAgent, s.AutoUpdate, s.RefreshInterval = "Renamed", true, "ProviderClient/1.2", true, 600
			}, true},
			{"disabled", nil, func(c *model.Config) { c.Subscriptions[0].Disabled = true }, false},
			{"URL", nil, func(c *model.Config) { c.Subscriptions[0].URL = "https://other.invalid/list" }, false},
			{"mode", nil, func(c *model.Config) { c.Subscriptions[0].Mode = model.SubscriptionAuto }, false},
			{"selection", nil, func(c *model.Config) { c.Subscriptions[0].Selected = "reserve" }, false},
			{"selection required", nil, func(c *model.Config) { c.Subscriptions[0].SelectionRequired = true }, false},
			{"backup order", nil, func(c *model.Config) { c.Subscriptions[0].ManualBackups = []string{"reserve", "backup"} }, false},
			{"absent and empty backups", func(c *model.Config) { c.Subscriptions[0].ManualBackups = nil },
				func(c *model.Config) { c.Subscriptions[0].ManualBackups = []string{} }, true},
			{"member order", nil, func(c *model.Config) {
				c.Connections[0], c.Connections[1] = c.Connections[1], c.Connections[0]
			}, false},
			{"member leaves feed", nil, func(c *model.Config) { c.Connections[1].Subscription = "other" }, false},
			{"member joins feed", nil, func(c *model.Config) { c.Connections[3].Subscription = "feed" }, false},
			{"disabled member profile still compared", nil, func(c *model.Config) { c.Connections[1].Link = "placeholder" }, false},
			{"empty feed has equal membership", func(c *model.Config) { c.Connections = nil },
				func(c *model.Config) { c.Connections = []model.Connection{} }, true},
		}},
	} {
		t.Run(suite.name, func(t *testing.T) {
			for _, tc := range suite.cases {
				t.Run(tc.name, func(t *testing.T) {
					configure := func(change edit) *model.Config {
						cfg := suite.setup()
						if change != nil {
							change(cfg)
						}
						return cfg
					}
					current, next := configure(tc.applied), configure(tc.draft)
					wantCurrent, wantNext := configure(tc.applied), configure(tc.draft)
					assertInputsUnchanged := func(operation string) {
						t.Helper()
						if !reflect.DeepEqual(current, wantCurrent) || !reflect.DeepEqual(next, wantNext) {
							t.Fatalf("%s modified the applied or draft configuration", operation)
						}
					}
					if got := dnsRouteMatches(current, next); got != tc.match {
						t.Errorf("route matches = %t, want %t", got, tc.match)
					}
					assertInputsUnchanged("route comparison")
					if got := probeDNSPolicyChanged(current, next); got != !tc.match {
						t.Errorf("probe DNS policy changed = %t, want %t", got, !tc.match)
					}
					assertInputsUnchanged("probe policy comparison")
				})
			}
		})
	}
}

func TestDNSRouteAdmissionRegression(t *testing.T) {
	config := func() *model.Config {
		return &model.Config{
			DNS: model.DNS{
				Route: "connection", Connection: "primary", Failure: "strict",
				Upstreams: []string{"https://resolver.invalid/dns-query"},
			},
			// Typed profiles keep independent raw-profile restrictions out of the decision.
			Connections: []model.Connection{
				{ID: "primary", Type: model.ConnLink, Detour: "carrier"},
				{ID: "other", Type: model.ConnWireGuard},
				{ID: "carrier", Type: model.ConnWireGuard},
			},
		}
	}
	for _, tc := range []struct {
		name      string
		edit      func(*model.Config, *model.Config) *model.Config
		probe     error
		tokenless error
	}{
		{"same route", nil, nil, nil},
		{"no applied configuration", func(_, _ *model.Config) *model.Config { return nil },
			errDNSConnectionNotApplied, ErrPanelAccess},
		{"changed running profile", func(current, next *model.Config) *model.Config {
			next.Connections[0].Disabled = true
			return current
		}, errDNSConnectionNotApplied, ErrPanelAccess},
		{"only exact detour carrier changed", func(current, next *model.Config) *model.Config {
			next.Connections[2].Disabled = true
			return current
		}, errDNSConnectionNotApplied, ErrPanelAccess},
		{"only unrelated profile changed", func(current, next *model.Config) *model.Config {
			next.Connections[1].Disabled = true
			return current
		}, nil, nil},
		{"credentialed probe can select another unchanged running profile", func(current, next *model.Config) *model.Config {
			next.DNS.Connection = "other"
			return current
		}, nil, ErrPanelAccess},
		{"credentialed probe can use an applied profile outside the applied DNS route", func(current, _ *model.Config) *model.Config {
			current.DNS.Route = "direct"
			return current
		}, nil, ErrPanelAccess},
		{"failure policy change still requires a token", func(current, next *model.Config) *model.Config {
			next.DNS.Failure = "direct"
			return current
		}, nil, ErrPanelAccess},
		{"retained connection does not authorize another resolver", func(current, next *model.Config) *model.Config {
			next.DNS.Upstreams = []string{"https://other.invalid/dns-query"}
			return current
		}, nil, ErrPanelAccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current, next := config(), config()
			if tc.edit != nil {
				current = tc.edit(current, next)
			}
			if got := CheckDNSProbeAccess(t.Context(), current, next); got != tc.probe {
				t.Errorf("credentialed DNS probe = %v, want %v", got, tc.probe)
			}
			ctx := RestrictPanelAccess(t.Context())
			if got := CheckDNSProbeAccess(ctx, current, next); got != tc.tokenless {
				t.Errorf("token-exempt DNS probe = %v, want %v", got, tc.tokenless)
			}
			if got := CheckPanelAccess(ctx, current, next); got != tc.tokenless {
				t.Errorf("token-exempt Apply admission = %v, want %v", got, tc.tokenless)
			}
		})
	}
}
