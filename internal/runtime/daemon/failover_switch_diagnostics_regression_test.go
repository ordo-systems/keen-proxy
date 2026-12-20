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
	if got := audit.Find(journal.Query{}, nil).Entries; len(got) != 0 {
		t.Fatalf("all-down report before hysteresis: %+v", got)
	}
	d.switchLocked(now.Add(3 * time.Second))
	if got := audit.Find(journal.Query{}, nil).Entries; len(got) != 1 {
		t.Errorf("all-down reports at hysteresis threshold: got %d, want 1", len(got))
	}
	d.switchLocked(now.Add(4 * time.Second))
	reports := audit.Find(journal.Query{}, nil).Entries
	if len(reports) != 1 {
		t.Fatalf("all-down reports: got %d, want 1", len(reports))
	}
	if got := reports[0]; got.Actor != "watchdog" || got.Action != "No working connection" ||
		got.Target != "primary" || got.Result != "error" ||
		!strings.Contains(got.Details, "\u00abPrimary exit\u00bb \u2192 \u00abBackup exit\u00bb") ||
		!strings.Contains(got.Details, "traffic remains on") ||
		!strings.HasSuffix(got.Details, "\u00abPrimary exit\u00bb") {
		t.Errorf("wrong all-down report: %+v", got)
	}
	if d.failover.activeLocked("primary") != "" || d.failover.activeLocked("local") != "direct" || d.failover.allDown["local"] {
		t.Errorf("no-op switch changed selection or reported Direct as unavailable")
	}
}

func TestSubscriptionSelectionFailureKeepsActiveAndAudit(t *testing.T) {
	var logs bytes.Buffer
	audit := journal.New(journal.Options{Memory: 10})
	// With no running core, the zero engine refuses the switch to b.
	d := Daemon{
		cfg:      &model.Config{},
		log:      slog.New(slog.NewJSONHandler(&logs, nil)),
		journals: journal.Set{journal.Audit: audit},
		subscriptionRuntime: subscriptionRuntime{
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

	if active != "a" {
		t.Errorf("active member after rejected switch = %q, want a", active)
	}
	for _, entry := range audit.Find(journal.Query{}, nil).Entries {
		if entry.Result == "ok" {
			t.Errorf("rejected switch recorded a successful audit: %+v", entry)
		}
	}
	for line := range bytes.Lines(logs.Bytes()) {
		var event map[string]any
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatalf("decode selector diagnostic: %v", err)
		}
		msg, _ := event[slog.MessageKey].(string)
		if event[slog.LevelKey] == slog.LevelError.String() &&
			event["subscription"] == "feed" && event["to"] == "b" && strings.Contains(msg, "selector") {
			return
		}
	}
	t.Errorf("no selector refusal diagnostic for subscription feed and member b: %s", logs.Bytes())
}
