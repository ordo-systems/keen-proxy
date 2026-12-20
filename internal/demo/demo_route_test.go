package demo

import (
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestDemoRouteIncludesDestinationPort(t *testing.T) {
	cfg := &model.Config{}
	cfg.Defaults()
	d := &Demo{cfg: cfg, journals: journal.NewSet("")}
	d.addDemoRoute(time.Unix(1, 0))
	entries := d.Journal(journal.Routes).Find(journal.Query{}, nil).Entries
	require.Len(t, entries, 1, "missing demo destination port: %+v", entries)
	require.Equal(t, uint16(443), entries[0].DestinationPort, "missing demo destination port: %+v", entries)
}

func TestDemoRouteIncludesRepeatedConnection(t *testing.T) {
	cfg := &model.Config{}
	cfg.Defaults()
	d := &Demo{cfg: cfg, journals: journal.NewSet("")}
	d.addDemoRoute(time.Unix(3, 0))
	entries := d.Journal(journal.Routes).Find(journal.Query{}, nil).Entries
	require.Len(t, entries, 2, "missing repeated demo connection: %+v", entries)
	require.Equal(t, entries[1].Host, entries[0].Host, "missing repeated demo connection: %+v", entries)
	require.Equal(t, entries[1].Outbound, entries[0].Outbound, "missing repeated demo connection: %+v", entries)
	require.NotEqual(t, entries[1].Client, entries[0].Client, "missing repeated demo connection: %+v", entries)
}
