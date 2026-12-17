package daemon

import (
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/model"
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
	if d.active["primary"] != "" || d.active["local"] != "direct" || d.allDown["local"] {
		t.Errorf("no-op switch changed selection or reported Direct as unavailable")
	}
}
