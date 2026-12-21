package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDemoFirewallAudit(t *testing.T) {
	s, fake := newServer()
	s.D = demo.New(fake.cfg)
	w := do(t, s.Handler(), "GET", "/api/journal/audit?target=firewall", "", s.Token, lan)
	require.Equal(t, 200, w.Code, "audit status")
	var page struct {
		Entries []journal.Entry `json:"entries"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
	require.Len(t, page.Entries, 4, "demo recovery entries: %+v", page.Entries)
	seen := map[string]bool{}
	times := map[time.Time]bool{}
	for _, e := range page.Entries {
		require.False(t, times[e.Time], "demo history collapsed to one timestamp: %+v", page.Entries)
		times[e.Time] = true
		age := time.Since(e.Time)
		require.Positive(t, age, "demo event outside recent history: %+v", e)
		require.Less(t, age, 5*time.Minute, "demo event outside recent history: %+v", e)
		if e.Firewall == nil {
			require.Contains(t, e.Details, "trigger: not recorded;", "legacy demo must explicitly identify missing source metadata: %s", e.Details)
			seen["legacy"] = true
			continue
		}
		f := e.Firewall
		require.NotNil(t, f.DurationMS, "missing evidence: %+v", f)
		require.GreaterOrEqual(t, *f.DurationMS, int64(0), "missing evidence: %+v", f)
		require.NotNil(t, f.Before, "missing evidence: %+v", f)
		seen[f.Trigger+":"+f.Outcome] = true
		if f.Outcome == "restored" {
			require.Equal(t, "Interception rules restored", e.Action, "incorrect recovered event: %+v", e)
			require.Equal(t, "warn", e.Result, "incorrect recovered event: %+v", e)
		} else {
			require.Equal(t, "Interception rules not restored", e.Action, "incorrect failure event: %+v", e)
			require.Equal(t, "error", e.Result, "incorrect failure event: %+v", e)
			require.NotNil(t, f.After, "incorrect failure event: %+v", e)
		}
	}
	for _, key := range []string{"legacy", "netfilter_hook:restored", "watchdog:restored", "netfilter_hook:verify_failed"} {
		require.True(t, seen[key], "missing demo case: %s", key)
	}
}

func TestDemoAuditTimelineFollowsJournalOrder(t *testing.T) {
	s, fake := newServer()
	s.D = demo.New(fake.cfg)
	w := do(t, s.Handler(), "GET", "/api/journal/audit", "", s.Token, lan)
	require.Equal(t, 200, w.Code, "audit status")
	var page struct {
		Entries []journal.Entry `json:"entries"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
	require.Len(t, page.Entries, 11, "incomplete demo timeline: %+v", page.Entries)
	for i := 1; i < len(page.Entries); i++ {
		require.False(t, page.Entries[i].Time.After(page.Entries[i-1].Time), "newest-first journal moved forward in time at %d: %v then %v", i, page.Entries[i-1].Time, page.Entries[i].Time)
	}
}

func TestDemoStatusRegressionRouterTimezoneJSON(t *testing.T) {
	s := &Server{D: demo.New(&model.Config{}), Token: "test-token"}
	w := do(t, s.Handler(), http.MethodGet, "/api/status", "", s.Token, lan)
	var got struct {
		RouterTimezone         string `json:"router_timezone"`
		RouterUTCOffsetMinutes *int   `json:"router_utc_offset_minutes"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	require.Equal(t, http.StatusOK, w.Code, "demo status router timezone = %+v", got)
	require.Equal(t, "UTC", got.RouterTimezone, "demo status router timezone = %+v", got)
	require.NotNil(t, got.RouterUTCOffsetMinutes, "demo status router timezone = %+v", got)
	require.Zero(t, *got.RouterUTCOffsetMinutes, "demo status router timezone = %+v", got)
}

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
			s := &Server{D: demo.New(&tc.cfg), Token: "test-token"}
			w := do(t, s.Handler(), http.MethodGet, "/api/status", "", s.Token, lan)
			require.Equal(t, http.StatusOK, w.Code, "GET /api/status: %s", w.Body)
			var st struct {
				Started       time.Time       `json:"started"`
				Subscriptions json.RawMessage `json:"subscriptions"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &st))
			if len(tc.want) == 0 {
				require.Empty(t, st.Subscriptions, "empty demo should omit subscriptions; got %s", st.Subscriptions)
				return
			}
			var feeds map[string]daemon.SubscriptionInfo
			require.NoError(t, json.Unmarshal(st.Subscriptions, &feeds), "decode subscriptions: got %q", st.Subscriptions)
			require.Len(t, feeds, len(tc.want), "started=%v", st.Started)
			require.False(t, st.Started.IsZero(), "started=%v", st.Started)
			for _, want := range tc.want {
				t.Run(want.id, func(t *testing.T) {
					info := feeds[want.id]
					assert.Equal(t, want.active, info.Active)
					assert.Equal(t, want.members, info.Members)
					assert.True(t, info.LastCheck.Equal(st.Started), "want checked at startup (%v); got %v", st.Started, info.LastCheck)
					assert.True(t, info.LastUpdated.Equal(st.Started), "want updated at startup (%v); got %v", st.Started, info.LastUpdated)
					assert.False(t, info.Pending, "want no pending update")
					var next time.Time
					if want.refresh > 0 {
						next = st.Started.Add(want.refresh)
					}
					assert.True(t, info.NextCheck.Equal(next), "next check=%v, want %v", info.NextCheck, next)
					quota := info.Userinfo
					if assert.NotNil(t, quota, "want synthetic traffic usage") {
						assert.Positive(t, quota.Upload, "quota=%+v", quota)
						assert.Positive(t, quota.Download, "quota=%+v", quota)
						assert.Less(t, quota.Upload+quota.Download, quota.Total, "want synthetic traffic usage below quota: %+v", quota)
						assert.Greater(t, quota.Expire, st.Started.Unix(), "want future expiry: %+v", quota)
					}
				})
			}
		})
	}
}
