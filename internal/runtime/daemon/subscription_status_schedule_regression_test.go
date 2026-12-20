package daemon

import (
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
)

func TestSubscriptionStatusNextCheck(t *testing.T) {
	const id = "synthetic-feed"
	started := time.Date(2026, 1, 2, 9, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name     string
		state    *subState
		wantNext string
	}{
		{name: "before_first_check", wantNext: "2026-01-02T09:15:00Z"},
		{
			name: "after_a_check",
			state: &subState{
				lastCheck:   time.Date(2026, 1, 2, 9, 20, 0, 0, time.UTC),
				lastUpdated: time.Date(2026, 1, 2, 9, 9, 0, 0, time.UTC),
			},
			wantNext: "2026-01-02T09:35:00Z",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := Daemon{
				cfg: &model.Config{Subscriptions: []model.Subscription{
					{ID: id, AutoUpdate: true, RefreshInterval: 900},
				}},
				started:       started,
				subscriptions: subscriptionRuntime{subChains: []compile.SubscriptionChain{{ID: id, Members: []string{"synthetic-member"}}}},
			}
			if tt.state != nil {
				d.subscriptions.subs = map[string]*subState{id: tt.state}
			}
			d.mu.Lock()
			got, ok := d.subscriptionInfoLocked()[id]
			d.mu.Unlock()
			if !ok {
				t.Fatal("configured subscription is missing from status")
			}
			if tt.state == nil && !got.LastCheck.IsZero() {
				t.Errorf("LastCheck = %s, want zero before the first check", got.LastCheck)
			}
			if next := got.NextCheck.Format(time.RFC3339); next != tt.wantNext {
				t.Errorf("NextCheck = %s, want %s", next, tt.wantNext)
			}
		})
	}
}
