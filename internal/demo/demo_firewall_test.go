package demo

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestDemoJournalsSurviveMalformedFirewallFixture(t *testing.T) {
	cfg := &model.Config{}
	cfg.Defaults()
	d := &Demo{cfg: cfg}
	d.startJournals([]byte("{"))

	audit := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	if len(audit) == 0 {
		t.Fatal("other demo audit entries were not seeded")
	}
	for _, e := range audit {
		if e.Target == "firewall" {
			t.Fatalf("malformed fixture produced a firewall entry: %+v", e)
		}
	}

	warnings := d.Journal(journal.System).Find(journal.Query{Text: "invalid embedded firewall demo"}, nil).Entries
	if len(warnings) != 1 || warnings[0].Level != "WARN" {
		t.Fatalf("expected one fixture warning: %+v", warnings)
	}
}
