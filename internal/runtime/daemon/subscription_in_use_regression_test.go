package daemon

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// The split-network and off-client cases characterize current reference
// detection only, not traffic handling or refresh policy.
func TestSubscriptionInUseReferences(t *testing.T) {
	const feed, other = "feed", "feed-backup"
	tests := []struct {
		name string
		cfg  model.Config
		want bool
	}{
		{
			name: "no references",
		},
		{
			name: "enabled group after nonmatching and disabled groups",
			cfg: model.Config{Groups: []model.Group{
				{Target: other}, {Disabled: true, Target: feed}, {Target: feed},
			}},
			want: true,
		},
		{
			name: "disabled group only",
			cfg:  model.Config{Groups: []model.Group{{Disabled: true, Target: feed}}},
		},
		{
			name: "network after nonmatching network",
			cfg: model.Config{Networks: []model.Network{
				{Mode: model.ModeFull, Target: other}, {Mode: model.ModeFull, Target: feed},
			}},
			want: true,
		},
		{
			name: "split network still counts its configured target",
			cfg:  model.Config{Networks: []model.Network{{Mode: model.ModeSplit, Target: feed}}},
			want: true,
		},
		{
			name: "client after nonmatching client",
			cfg: model.Config{Clients: []model.Client{
				{Mode: model.ModeFull, Target: other}, {Mode: model.ModeFull, Target: feed},
			}},
			want: true,
		},
		{
			name: "off client still counts its configured target",
			cfg:  model.Config{Clients: []model.Client{{Mode: model.ModeOff, Target: feed}}},
			want: true,
		},
		{
			name: "DNS routes through subscription",
			cfg:  model.Config{DNS: model.DNS{Route: "connection", Connection: feed}},
			want: true,
		},
		// Defensive case: validation rejects dns.connection with a direct route.
		{
			name: "direct DNS ignores stored target",
			cfg:  model.Config{DNS: model.DNS{Route: "direct", Connection: feed}},
		},
		{
			name: "connection DNS targets another feed",
			cfg:  model.Config{DNS: model.DNS{Route: "connection", Connection: other}},
		},
		{
			name: "membership and unrelated targets do not count",
			cfg: model.Config{
				Subscriptions: []model.Subscription{{ID: feed}, {ID: other}},
				Connections:   []model.Connection{{ID: "feed-member", Subscription: feed}},
				Groups:        []model.Group{{Target: other}},
				Networks:      []model.Network{{Mode: model.ModeFull, Target: other}},
				Clients:       []model.Client{{Mode: model.ModeFull, Target: other}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &Daemon{cfg: &tt.cfg}
			d.mu.Lock()
			defer d.mu.Unlock()
			if got := d.subscriptionInUseLocked(feed); got != tt.want {
				t.Errorf("subscription in use = %t, want %t", got, tt.want)
			}
		})
	}
}
