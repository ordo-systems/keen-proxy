package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/daemon"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestDemoSubscriptionsStatus(t *testing.T) {
	member := func(id, feed, host string, disabled bool) model.Connection {
		return model.Connection{ID: id, Subscription: feed, Type: model.ConnLink, Link: "socks5://" + host + ":1080", Disabled: disabled}
	}
	type wantFeed struct {
		id, active string
		members    []string
		refresh    time.Duration
	}
	for _, tc := range []struct {
		name string
		cfg  model.Config
		want []wantFeed
	}{
		{name: "no subscriptions"},
		{
			name: "single empty subscription",
			cfg: model.Config{Subscriptions: []model.Subscription{
				{ID: "empty", URL: "https://feeds.example/empty", Mode: model.SubscriptionAuto, AutoUpdate: true, RefreshInterval: 300},
			}},
			want: []wantFeed{{id: "empty", active: "block", members: []string{"block"}, refresh: 5 * time.Minute}},
		},
		{
			name: "configured subscriptions",
			cfg: model.Config{
				Subscriptions: []model.Subscription{
					{ID: "auto", URL: "https://feeds.example/auto", Mode: model.SubscriptionAuto, AutoUpdate: true, RefreshInterval: 180},
					{ID: "manual", URL: "https://feeds.example/manual", Mode: model.SubscriptionManual, Selected: "manual-pin", RefreshInterval: 240},
					{ID: "disabled", URL: "https://feeds.example/disabled", Mode: model.SubscriptionAuto, Disabled: true, AutoUpdate: true, RefreshInterval: 360},
					{ID: "unavailable", URL: "https://feeds.example/unavailable", Mode: model.SubscriptionManual, Selected: "unavailable-pin", ManualBackups: []string{"backup"}},
				},
				Connections: []model.Connection{
					member("auto-disabled", "auto", "192.0.2.1", true),
					member("auto-z", "auto", "192.0.2.2", false),
					member("manual-first", "manual", "192.0.2.3", false),
					member("auto-a", "auto", "192.0.2.4", false),
					member("manual-pin", "manual", "192.0.2.5", false),
					member("disabled-member", "disabled", "192.0.2.6", false),
					member("unavailable-pin", "unavailable", "192.0.2.7", true),
					member("backup", "unavailable", "192.0.2.8", false),
				},
			},
			want: []wantFeed{
				{id: "auto", active: "auto-z", members: []string{"auto-z", "auto-a"}, refresh: 3 * time.Minute},
				{id: "manual", active: "manual-pin", members: []string{"manual-first", "manual-pin"}},
				{id: "disabled", active: "block", members: []string{"block"}},
				{id: "unavailable", active: "block", members: []string{"block"}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Status needs no background demo journal.
			s := &Server{D: &Demo{cfg: &tc.cfg, started: time.Now()}, Token: "test-token"}
			w := do(t, s.Handler(), http.MethodGet, "/api/status", "", s.Token, lan)
			if w.Code != http.StatusOK {
				t.Fatalf("GET /api/status: %d %s", w.Code, w.Body)
			}
			var st struct {
				Started       time.Time       `json:"started"`
				Subscriptions json.RawMessage `json:"subscriptions"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
				t.Fatal(err)
			}
			if len(tc.want) == 0 {
				if len(st.Subscriptions) != 0 {
					t.Fatalf("empty demo should omit subscriptions; got %s", st.Subscriptions)
				}
				return
			}
			var feeds map[string]daemon.SubscriptionInfo
			if err := json.Unmarshal(st.Subscriptions, &feeds); err != nil {
				t.Fatalf("decode subscriptions: %v (got %q)", err, st.Subscriptions)
			}
			if len(feeds) != len(tc.want) || st.Started.IsZero() {
				t.Fatalf("started=%v, got %d subscriptions, want %d", st.Started, len(feeds), len(tc.want))
			}
			for _, want := range tc.want {
				t.Run(want.id, func(t *testing.T) {
					info := feeds[want.id]
					if info.Active != want.active || !slices.Equal(info.Members, want.members) {
						t.Errorf("active=%q members=%v, want %q %v", info.Active, info.Members, want.active, want.members)
					}
					if !info.LastCheck.Equal(st.Started) || !info.LastUpdated.Equal(st.Started) || info.Pending {
						t.Errorf("want checked and updated at startup (%v) without a pending update; got checked=%v updated=%v pending=%t",
							st.Started, info.LastCheck, info.LastUpdated, info.Pending)
					}
					var next time.Time
					if want.refresh > 0 {
						next = st.Started.Add(want.refresh)
					}
					if !info.NextCheck.Equal(next) {
						t.Errorf("next check=%v, want %v", info.NextCheck, next)
					}
					if quota := info.Userinfo; quota == nil || quota.Upload <= 0 || quota.Download <= 0 ||
						quota.Upload+quota.Download >= quota.Total || quota.Expire <= st.Started.Unix() {
						t.Errorf("want synthetic traffic usage below quota with a future expiry; got %+v", quota)
					}
				})
			}
		})
	}
}
