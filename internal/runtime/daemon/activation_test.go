package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/require"
)

func TestDisabledHealthAndSelectionAfterRecompile(t *testing.T) {
	d := New(Options{})
	d.cfg = &model.Config{Connections: []model.Connection{{ID: "primary", Type: model.ConnLink, Link: "socks5://203.0.113.1:1080", Disabled: true, Fallback: "reserve"}, {ID: "reserve", Type: model.ConnLink, Link: "socks5://203.0.113.2:1080", Disabled: true}}}
	d.cfg.Defaults()
	d.live.Store(d.cfg)
	d.failover.setActiveLocked("primary", "primary")
	d.failover.health["primary"] = &health{known: true, ok: true}
	out, err := compile.Compile(compile.Input{Config: d.cfg})
	require.NoError(t, err)
	d.failover.setChainsLocked(out.Failover)
	d.reselectLocked()
	fo, hs := d.failoverInfoLocked()
	require.Equal(t, model.TargetBlock, fo["primary"].Active, "stale runtime state: %v %v", fo, hs)
	require.False(t, hs["primary"].OK, "stale runtime state: %v %v", fo, hs)
	require.Equal(t, "connection is disabled", hs["primary"].Error, "stale runtime state: %v %v", fo, hs)
	require.Empty(t, probeMembers(d.cfg), "disabled probe state retained")
	require.Empty(t, d.failover.health, "disabled probe state retained")
	d.switchLocked(time.Now())
	_, err = d.DiagnosticChecks(context.Background(), "primary")
	require.ErrorIs(t, err, ErrDiagnosticConnection)
	_, err = d.probe(context.Background(), "primary", "http://invalid.invalid/")
	require.Error(t, err, "disabled probe accepted")

	d.cfg.Connections[1].Disabled = false
	out, err = compile.Compile(compile.Input{Config: d.cfg})
	require.NoError(t, err)
	d.failover.setChainsLocked(out.Failover)
	d.reselectLocked()
	fo, _ = d.failoverInfoLocked()
	require.Equal(t, "reserve", fo["primary"].Active, "re-enabled reserve not restored: %v", fo)
	require.Equal(t, []string{"reserve"}, probeMembers(d.cfg), "re-enabled reserve not restored: %v", fo)
}

func TestDisabledDomainsLeaveCacheRefreshAndConflicts(t *testing.T) {
	now := time.Now()
	cfg := &model.Config{Groups: []model.Group{
		{Name: "off", Target: "direct", Entries: []string{"off.example"}, DisabledEntries: []string{"OFF.EXAMPLE"}},
		{Name: "active", Target: "direct", Entries: []string{"active.example"}},
	}}
	records := []domaincache.Record{{Name: "off.example", ObservedAt: now}, {Name: "www.off.example", ObservedAt: now}, {Name: "www.active.example", ObservedAt: now}}
	require.Equal(t, []string{"active.example", "www.active.example"}, refreshDomainNames(cfg, records, now))
	d := New(Options{})
	d.live.Store(cfg)
	_, err := d.RefreshDomains(context.Background(), []string{"off.example"}, false)
	require.Error(t, err, "inactive domain accepted for live refresh")
	require.Empty(t, domainConflicts(cfg, records))
}
