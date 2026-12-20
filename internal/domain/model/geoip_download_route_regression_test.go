package model

import "testing"

func TestGeoIPDownloadRouteSelectionAndOwnership(t *testing.T) {
	const route = "download"
	link := Connection{ID: route, Type: ConnLink}
	backup := Connection{ID: "backup", Type: ConnWireGuard}
	for _, tt := range []struct {
		name        string
		id          string
		connections []Connection
		feeds       []Subscription
		connPos     int // One-based; zero means no configured connection.
		feedPos     int // One-based; zero means no configured subscription.
		wantErr     string
	}{
		{
			name:        "omitted_uses_direct",
			connections: []Connection{{ID: "", Type: ConnLink}},
			feeds:       []Subscription{{ID: ""}},
		},
		{
			name:        "direct_reserved_before_configured_ids",
			id:          TargetDirect,
			connections: []Connection{{ID: "direct", Type: ConnLink}},
			feeds:       []Subscription{{ID: "direct"}},
		},
		{
			name:        "block_reserved_before_configured_ids",
			id:          TargetBlock,
			connections: []Connection{{ID: "block", Type: ConnLink}},
			feeds:       []Subscription{{ID: "block"}},
			wantErr:     `geoip.download_via: "block" is not a download route`,
		},
		{
			name:        "subscription_wins_id_collision",
			id:          route,
			connections: []Connection{link, backup},
			feeds:       []Subscription{{ID: route, Mode: SubscriptionManual, Selected: "backup"}},
			feedPos:     1,
		},
		{
			name:    "disabled_subscription_returns_owned_element",
			id:      route,
			feeds:   []Subscription{{ID: "other", Mode: SubscriptionAuto}, {ID: route, Mode: SubscriptionAuto, Disabled: true}},
			feedPos: 2,
		},
		{
			name:    "empty_subscription_returns_owned_element",
			id:      route,
			feeds:   []Subscription{{ID: route, Mode: SubscriptionAuto}},
			feedPos: 1,
		},
		{
			name:    "selection_required_subscription_returns_owned_element",
			id:      route,
			feeds:   []Subscription{{ID: route, Mode: SubscriptionManual, SelectionRequired: true}},
			feedPos: 1,
		},
		{
			name: "member_rejected_before_profile_even_without_feed",
			id:   route,
			connections: []Connection{
				{ID: route, Type: "unsupported", Subscription: "unlisted"}, link,
			},
			wantErr: `geoip.download_via: "download" is a subscription member, not a standalone connection`,
		},
		{
			name:        "unknown_does_not_pick_another_connection",
			id:          route,
			connections: []Connection{backup},
			wantErr:     `geoip.download_via: unknown connection "download"`,
		},
		{
			name: "rejected_first_match_does_not_pick_later_match_or_fallback",
			id:   route,
			connections: []Connection{
				{ID: route, Type: ConnSingBox, Outbound: map[string]any{"type": "socks", "network": "udp"}, Fallback: "backup"},
				link, backup,
			},
			wantErr: `geoip.download_via: "download" is not a TCP-capable tunnel or bound router interface`,
		},
		{
			name: "disabled_link_returns_first_matching_owned_element",
			id:   route,
			connections: []Connection{
				backup, {ID: route, Type: ConnLink, Disabled: true, Fallback: "backup"}, link,
			},
			connPos: 2,
		},
		{
			name:        "wireguard",
			id:          route,
			connections: []Connection{backup, {ID: route, Type: ConnWireGuard}},
			connPos:     2,
		},
		{
			name:        "amneziawg",
			id:          route,
			connections: []Connection{{ID: route, Type: ConnAmneziaWG}},
			connPos:     1,
		},
		{
			name: "bound_router_interface",
			id:   route,
			connections: []Connection{
				{ID: route, Type: ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "synthetic0"}},
			},
			connPos: 1,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{GeoIP: GeoIP{DownloadVia: tt.id}, Connections: tt.connections, Subscriptions: tt.feeds}
			got, err := cfg.GeoIPDownloadRoute()
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
			} else if err == nil || err.Error() != tt.wantErr {
				t.Errorf("error = %v, want %q", err, tt.wantErr)
			}
			var wantConn *Connection
			if tt.connPos > 0 {
				wantConn = &cfg.Connections[tt.connPos-1]
			}
			var wantSub *Subscription
			if tt.feedPos > 0 {
				wantSub = &cfg.Subscriptions[tt.feedPos-1]
			}
			if got.Connection != wantConn {
				t.Errorf("connection = %p, want original config element %p", got.Connection, wantConn)
			}
			if got.Subscription != wantSub {
				t.Errorf("subscription = %p, want original config element %p", got.Subscription, wantSub)
			}
		})
	}
}
