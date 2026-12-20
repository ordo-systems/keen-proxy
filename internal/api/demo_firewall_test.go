package api

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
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
