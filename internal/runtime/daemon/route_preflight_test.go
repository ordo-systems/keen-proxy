package daemon

import (
	"context"
	"errors"
	"os"
	"strconv"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNativeRoutePreflightPreservesActiveDependencies(t *testing.T) {
	t.Run("iptables to nftables", func(t *testing.T) {
		assertRejectedRouteMigration(t, model.FirewallBackendIPTables, model.FirewallBackendNFTables)
	})
	t.Run("nftables to iptables", func(t *testing.T) {
		assertRejectedRouteMigration(t, model.FirewallBackendNFTables, model.FirewallBackendIPTables)
	})
}

func assertRejectedRouteMigration(t *testing.T, from, to string) {
	t.Helper()
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.Firewall.Backend = from
	cfg.Intercept.Mode = model.InterceptRedirect
	cfg.LAN.Interface = "br-lan"
	port := freeTCPPort(t)
	cfg.DNS.Listen = "127.0.0.1:" + strconv.Itoa(int(port))
	path := writeSavedConfig(t, cfg)
	saved, err := os.ReadFile(path)
	require.NoError(t, err)
	runner := &nativeLifecycleRunner{watchdogRunner: watchdogRunner{missing: true}, dnsPort: port}
	d := newMemoryDaemon(t, path, runner)
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		return kmods.TProxyReadiness{State: kmods.TProxyReady}
	}
	d.runCtx = ctx
	t.Cleanup(d.shutdown)
	d.mu.Lock()
	blocked, err := d.startLocked(ctx, d.applyLocked)
	d.mu.Unlock()
	before := d.FirewallStatus(ctx)
	require.Nil(t, blocked, "start %s blocked", from)
	require.NoError(t, err, "start %s", from)
	require.Equal(t, "active", before.State)
	require.Equal(t, from, before.Backend)
	require.NotNil(t, before.Generation)
	core, dns := d.eng.Generation(), d.Status(ctx).DNS
	dnsListener := d.dns
	nftCommits, legacyApplies := runner.nftCommits, runner.applyCalls
	installed, missing := runner.installed, runner.missing
	failure := errors.New("synthetic conflicting TPROXY policy rule")
	next := d.Config()
	next.Firewall.Backend = to
	next.Intercept.Mode = model.InterceptTProxy
	next.DNS.Listen = "127.0.0.1:" + strconv.Itoa(int(freeTCPPort(t)))
	next.Intercept.FWMark, next.Intercept.RouteTable = 0x4000, 121
	next.Intercept.UDPPort = freeTCPPort(t)
	want := netfilter.TProxyRoute{Mark: 0x4000, Table: 121, Interfaces: []string{"br-lan"}}
	checks, acquisitions, saves := 0, 0, 0
	d.preflightTProxyRoute = func(route netfilter.TProxyRoute) error {
		checks++
		assert.Equal(t, want, route, "checked policy route")
		return failure
	}
	d.acquireTProxyRoute = func(netfilter.TProxyRoute) (func() error, error) {
		acquisitions++
		return nil, failure
	}
	d.saveConfig = func(string, *model.Config) error { saves++; return nil }
	err = d.Apply(ctx, next)
	assert.ErrorIs(t, err, failure, "Apply error")
	assert.Equal(t, 1, checks, "policy checks")
	assert.Zero(t, acquisitions, "policy acquisitions")
	assert.Zero(t, saves, "config saves")
	got := d.FirewallStatus(ctx)
	assert.Equal(t, "active", got.State, "route rejection disturbed active runtime")
	assert.Equal(t, from, got.Backend)
	if assert.NotNil(t, got.Generation) {
		assert.Equal(t, *before.Generation, *got.Generation)
	}
	assert.Equal(t, installed, runner.installed)
	assert.Equal(t, missing, runner.missing)
	assert.Equal(t, legacyApplies, runner.applyCalls)
	assert.Equal(t, nftCommits, runner.nftCommits)
	assert.True(t, d.eng.Generation() == core)
	assert.Same(t, dnsListener, d.dns)
	assert.Equal(t, dns, d.Status(ctx).DNS)
	assert.Equal(t, next.Revision, d.Config().Revision)
	raw, err := os.ReadFile(path)
	if assert.NoError(t, err, "read saved configuration") {
		assert.Equal(t, saved, raw, "rejected migration changed saved configuration")
	}
}
