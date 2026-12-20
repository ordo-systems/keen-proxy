package daemon

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFailoverSwitchReportsAllDownOnce(t *testing.T) {
	exerciseFailoverAllDownNotice(t, nil)
}

func exerciseFailoverAllDownNotice(t *testing.T, install func(*Daemon) func()) {
	t.Helper()
	now := time.Unix(1_700_000_000, 0)
	audit := journal.New(journal.Options{Memory: 10})
	d := Daemon{
		cfg: &model.Config{
			Failover:    model.Failover{DownAfter: 3},
			Connections: []model.Connection{{ID: "primary", Name: "Primary exit"}, {ID: "backup", Name: "Backup exit"}},
		},
		log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		journals: journal.Set{journal.Audit: audit},
		failover: failoverRuntime{
			chains: []compile.FailoverChain{
				{ID: "primary", Tag: "shared", Chain: []string{"primary", "backup"}},
				{ID: "local", Tag: "local", Chain: []string{"direct"}},
			},
			active:  map[string]string{"local": "direct"},
			allDown: map[string]bool{},
			health: map[string]*health{
				"primary": {known: true, since: now},
				"backup":  {known: true, since: now},
				"direct":  {known: true, since: now},
			},
		},
	}
	if install != nil {
		defer install(&d)()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.switchLocked(now.Add(2 * time.Second))
	require.Empty(t, audit.Find(journal.Query{}, nil).Entries, "all-down report before hysteresis")
	d.switchLocked(now.Add(3 * time.Second))
	assert.Len(t, audit.Find(journal.Query{}, nil).Entries, 1, "all-down reports at hysteresis threshold")
	d.switchLocked(now.Add(4 * time.Second))
	reports := audit.Find(journal.Query{}, nil).Entries
	require.Len(t, reports, 1, "all-down reports")
	got := reports[0]
	assert.Equal(t, "watchdog", got.Actor, "wrong all-down report: %+v", got)
	assert.Equal(t, "No working connection", got.Action, "wrong all-down report: %+v", got)
	assert.Equal(t, "primary", got.Target, "wrong all-down report: %+v", got)
	assert.Equal(t, "error", got.Result, "wrong all-down report: %+v", got)
	assert.Contains(t, got.Details, "\u00abPrimary exit\u00bb \u2192 \u00abBackup exit\u00bb", "wrong all-down report: %+v", got)
	assert.Contains(t, got.Details, "traffic remains on", "wrong all-down report: %+v", got)
	assert.True(t, strings.HasSuffix(got.Details, "\u00abPrimary exit\u00bb"), "wrong all-down report: %+v", got)
	assert.Empty(t, d.failover.activeLocked("primary"), "no-op switch changed selection")
	assert.Equal(t, "direct", d.failover.activeLocked("local"), "no-op switch changed selection")
	assert.False(t, d.failover.allDown["local"], "no-op switch reported Direct as unavailable")
}

func TestSubscriptionSelectionFailureKeepsActiveAndAudit(t *testing.T) {
	var logs bytes.Buffer
	audit := journal.New(journal.Options{Memory: 10})
	// With no running core, the zero engine refuses the switch to b.
	d := Daemon{
		cfg:      &model.Config{},
		log:      slog.New(slog.NewJSONHandler(&logs, nil)),
		journals: journal.Set{journal.Audit: audit},
		subscriptions: subscriptionRuntime{
			subChains: []compile.SubscriptionChain{{
				ID: "feed", Tag: compile.SubscriptionTagPrefix + "feed",
				Mode: model.SubscriptionManual, Selected: "b", Members: []string{"a", "b"},
			}},
		},
		failover: failoverRuntime{active: map[string]string{"feed": "a"}},
	}

	d.mu.Lock()
	d.switchSubscriptionsLocked(time.Unix(1_700_000_000, 0))
	active := d.failover.activeLocked("feed")
	d.mu.Unlock()

	assert.Equal(t, "a", active, "active member after rejected switch")
	for _, entry := range audit.Find(journal.Query{}, nil).Entries {
		assert.NotEqual(t, "ok", entry.Result, "rejected switch recorded a successful audit: %+v", entry)
	}
	for line := range bytes.Lines(logs.Bytes()) {
		var event map[string]any
		require.NoError(t, json.Unmarshal(line, &event), "decode selector diagnostic")
		msg, _ := event[slog.MessageKey].(string)
		if event[slog.LevelKey] == slog.LevelError.String() &&
			event["subscription"] == "feed" && event["to"] == "b" && strings.Contains(msg, "selector") {
			return
		}
	}
	assert.Failf(t, "no selector refusal diagnostic for subscription feed and member b", "%s", logs.Bytes())
}
