package demo

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestDemoActiveSubscriptionRouting(t *testing.T) {
	member := func(feed, id, ip string, disabled bool) model.Connection {
		return model.Connection{ID: id, Subscription: feed, Type: model.ConnLink, Link: "socks5://" + ip + ":1080", Disabled: disabled}
	}
	cfg := &model.Config{
		Subscriptions: []model.Subscription{
			{ID: "regional", URL: "https://feeds.example/regional", Mode: model.SubscriptionAuto},
			{ID: "single", URL: "https://feeds.example/single", Mode: model.SubscriptionAuto},
			{ID: "manual", URL: "https://feeds.example/manual", Mode: model.SubscriptionManual, Selected: "manual-pin", ManualBackups: []string{"manual-backup"}},
			{ID: "off-feed", URL: "https://feeds.example/off", Mode: model.SubscriptionAuto, Disabled: true},
			{ID: "off-pin", URL: "https://feeds.example/off-pin", Mode: model.SubscriptionManual, Selected: "inactive-pin", ManualBackups: []string{"active-backup"}},
			{ID: "empty", URL: "https://feeds.example/empty", Mode: model.SubscriptionAuto},
		},
		Connections: []model.Connection{
			member("regional", "regional-off", "192.0.2.10", true),
			member("regional", "regional-z", "192.0.2.11", false),
			member("regional", "regional-a", "192.0.2.12", false),
			member("single", "single-exit", "192.0.2.13", false),
			member("manual", "manual-backup", "192.0.2.14", false),
			member("manual", "manual-pin", "192.0.2.15", false),
			member("off-feed", "usable-member", "192.0.2.16", false),
			member("off-pin", "inactive-pin", "192.0.2.17", true),
			member("off-pin", "active-backup", "192.0.2.18", false),
		},
	}
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("invalid subscription fixture: %v", err)
	}
	for _, tc := range []struct{ name, target, want string }{
		{"auto skips disabled and uses configuration order", "regional", "regional-z"},
		{"auto accepts a single active member", "single", "single-exit"},
		{"manual uses the pin rather than the first member", "manual", "manual-pin"},
		{"disabled feed blocks despite an enabled member", "off-feed", "block"},
		{"disabled manual pin blocks despite an enabled backup", "off-pin", "block"},
		{"empty feed blocks", "empty", "block"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := demoActive(cfg, tc.target); got != tc.want {
				t.Fatalf("subscription %q routed to %q, want %q", tc.target, got, tc.want)
			}
		})
	}
}

func TestDemoActiveConnectionRouting(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{
		{ID: "primary", Type: model.ConnLink, Link: "socks5://198.51.100.10:1080", Fallback: "reserve"},
		{ID: "reserve", Type: model.ConnLink, Link: "socks5://198.51.100.11:1080", Fallback: model.TargetDirect},
		{ID: "off-with-backup", Type: model.ConnLink, Link: "socks5://198.51.100.12:1080", Disabled: true, Fallback: "reserve"},
		{ID: "off-without-backup", Type: model.ConnLink, Link: "socks5://198.51.100.13:1080", Disabled: true},
	}}
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("invalid connection fixture: %v", err)
	}
	for _, tc := range []struct{ name, target, want string }{
		{"explicit direct", "direct", "direct"},
		{"explicit block", "block", "block"},
		{"first connection simulates failure", "primary", "reserve"},
		{"later connection stays on its primary", "reserve", "reserve"},
		{"disabled connection uses enabled backup", "off-with-backup", "reserve"},
		{"no available exit blocks", "off-without-backup", "block"},
		{"unknown target blocks", "removed-profile", "block"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := demoActive(cfg, tc.target); got != tc.want {
				t.Fatalf("target %q routed to %q, want %q", tc.target, got, tc.want)
			}
		})
	}
}
