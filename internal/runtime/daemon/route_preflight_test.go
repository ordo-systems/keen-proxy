package daemon

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strconv"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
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
	if err != nil {
		t.Fatal(err)
	}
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
	if blocked != nil || err != nil || before.State != "active" || before.Backend != from || before.Generation == nil {
		t.Fatalf("start %s: blocked=%t error=%v status=%+v", from, blocked != nil, err, before)
	}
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
	want := netfilter.TProxyRoute{Mark: 0x4000, Table: 121}
	checks, acquisitions, saves := 0, 0, 0
	d.preflightTProxyRoute = func(route netfilter.TProxyRoute) error {
		checks++
		if route != want {
			t.Errorf("checked policy route = %+v, want %+v", route, want)
		}
		return failure
	}
	d.acquireTProxyRoute = func(netfilter.TProxyRoute) (func() error, error) {
		acquisitions++
		return nil, failure
	}
	d.saveConfig = func(string, *model.Config) error { saves++; return nil }
	err = d.Apply(ctx, next)
	if !errors.Is(err, failure) {
		t.Errorf("Apply error = %v, want conflict", err)
	}
	if checks != 1 || acquisitions != 0 || saves != 0 {
		t.Errorf("policy checks=%d acquisitions=%d saves=%d, want 1/0/0", checks, acquisitions, saves)
	}
	got := d.FirewallStatus(ctx)
	if got.State != "active" || got.Backend != from || got.Generation == nil || *got.Generation != *before.Generation ||
		runner.installed != installed || runner.missing != missing || runner.applyCalls != legacyApplies || runner.nftCommits != nftCommits ||
		d.eng.Generation() != core || d.dns != dnsListener || d.Status(ctx).DNS != dns || d.Config().Revision != next.Revision {
		t.Errorf("route rejection disturbed active runtime: status=%+v legacy applies=%d nft commits=%d core generations=%v/%v",
			got, runner.applyCalls, runner.nftCommits, core, d.eng.Generation())
	}
	if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, saved) {
		t.Errorf("rejected migration changed saved configuration: %v", err)
	}
}
