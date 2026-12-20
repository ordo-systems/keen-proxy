package demo

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestDemoJournalsSurviveMalformedFirewallFixture(t *testing.T) {
	cfg := &model.Config{}
	cfg.Defaults()
	d := &Demo{cfg: cfg}
	d.startJournals([]byte("{"))

	audit := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	require.NotEmpty(t, audit, "other demo audit entries were not seeded")
	for _, e := range audit {
		require.NotEqual(t, "firewall", e.Target, "malformed fixture produced a firewall entry: %+v", e)
	}

	warnings := d.Journal(journal.System).Find(journal.Query{Text: "invalid embedded firewall demo"}, nil).Entries
	require.Len(t, warnings, 1, "expected one fixture warning: %+v", warnings)
	require.Equal(t, "WARN", warnings[0].Level, "expected one fixture warning: %+v", warnings)
}
