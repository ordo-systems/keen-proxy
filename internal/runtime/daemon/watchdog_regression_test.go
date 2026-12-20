package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWatchdogDropsDiscoveryCanceledBeforeReconciliation(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	runner.missing = false
	accepted := []NDMSPolicy{{ID: "previous", Name: "Previous"}}
	d.readNDMS = func(context.Context) (ndmsSnapshot, string) {
		return ndmsSnapshot{policies: accepted}, ""
	}
	d.watch(t.Context())

	polled := make(chan struct{})
	d.readNDMS = func(context.Context) (ndmsSnapshot, string) {
		close(polled)
		return ndmsSnapshot{policies: []NDMSPolicy{{ID: "late", Name: "Late"}}}, ""
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	d.mu.Lock()
	go func() {
		defer close(done)
		d.watch(ctx)
	}()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	var polledWhileLocked bool
	select {
	case <-polled:
		polledWhileLocked = true
	case <-deadline.C:
	}
	cancel()
	d.mu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "canceled watchdog did not return after releasing the management lock")
	}
	require.True(t, polledWhileLocked, "management lock prevented NDMS discovery")
	status := d.NDMSPolicy()
	require.Equal(t, "ready", status.State, "canceled discovery replaced the previous catalog: %+v", status)
	require.Equal(t, accepted, status.Policies, "canceled discovery replaced the previous catalog: %+v", status)
}

func TestWatchdogKeepsDiscoveryDuringManagementOnlyCleanup(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	d.apply.startupBlocked = make(chan struct{})
	d.apply.startupFirewallCleanupPending = true
	d.planDetachPending = true
	runner.missing = false
	policies := []NDMSPolicy{{ID: "management", Name: "Management"}}
	d.readNDMS = func(context.Context) (ndmsSnapshot, string) {
		return ndmsSnapshot{policies: policies}, ""
	}
	var ready int
	d.opt.OnStartupBlocked = func() {
		ready++
		assert.True(t, runner.missing, "management readiness preceded removal of stale interception")
	}
	d.watch(t.Context())
	d.watch(t.Context())

	status := d.NDMSPolicy()
	require.Equal(t, "ready", status.State, "management-only watchdog did not publish discovery: %+v", status)
	require.Equal(t, policies, status.Policies, "management-only watchdog did not publish discovery: %+v", status)
	require.Equal(t, 1, ready, "management-only cleanup did not remove interception once")
	require.Equal(t, 0, runner.applyCalls, "management-only cleanup did not remove interception once")
	require.True(t, runner.missing, "management-only cleanup did not remove interception once")
}

func TestWatchdogRetriesPendingRollbackBeforeActiveTopology(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	d.readNDMS = nil
	previous := *d.cfg
	previous.LAN.Interface = "previous-lan"
	d.apply.rollbackPending = &previous
	var interfaces []string
	d.readTopology = func(cfg *model.Config) (topology.Topology, error) {
		interfaces = append(interfaces, cfg.LAN.Interface)
		return topology.Topology{}, errors.New("synthetic previous LAN unavailable")
	}
	var logs bytes.Buffer
	d.log = slog.New(slog.NewTextHandler(&logs, nil))
	d.watch(t.Context())
	d.watch(t.Context())
	require.Equal(t, []string{"previous-lan", "previous-lan"}, interfaces, "watchdog bypassed the pending rollback")
	require.Equal(t, 0, runner.applyCalls, "watchdog bypassed the pending rollback")
	require.Equal(t, 2, strings.Count(logs.String(), "msg=\"retry previous configuration\""), "missing diagnostics for unavailable rollback topology: %s", &logs)
}

const (
	watchdogMAC        = "02:00:00:00:00:01"
	watchdogOriginalIP = "192.0.2.10"
	watchdogMovedIP    = "192.0.2.11"
	watchdogClientName = "Station"
)

// watchdogAddressFixture starts an accepted core generation without wildcard listeners.
func watchdogAddressFixture(t *testing.T, withNDMS bool) (*Daemon, *watchdogRunner, func(string)) {
	t.Helper()
	holdMemoryLimit(t)
	cfg := &model.Config{}
	cfg.Defaults()
	cfg.LAN.Interface = "lan0"
	cfg.Intercept.Mode = model.InterceptRedirect
	cfg.Clients = []model.Client{{MAC: watchdogMAC, Name: watchdogClientName, Mode: model.ModeSplit}}
	cfg.Connections = []model.Connection{{
		ID: "synthetic", Name: "Synthetic", Type: model.ConnSingBox,
		Outbound: map[string]any{"type": "socks", "server": "192.0.2.20", "server_port": 1080},
	}}
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
	d.readNDMS = nil
	t.Cleanup(d.shutdown)
	if withNDMS {
		cfg.NDMSPolicy = "selected"
		cfg.Clients[0].Mode = model.ModeInherit
		d.ndms.observe(watchdogNDMSSnapshot("selected"), "")
		d.ndms.accepted, _ = d.ndms.candidate(cfg)
	}
	writeARP := func(ip string) {
		t.Helper()
		rows := "IP address HW type Flags HW address Mask Device\n" + ip + " 0x1 0x2 " + watchdogMAC + " * lan0\n"
		require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(rows), 0o600))
	}
	writeARP(watchdogOriginalIP)
	d.cfg = cfg
	d.live.Store(cfg)
	d.topology.Ingress.Interfaces = []string{"lan0"}
	d.neighbors = d.readNeighbors(d.topology.Ingress.Interfaces, false)
	out, err := d.compileLocked(nil)
	require.NoError(t, err)
	d.plan, d.planOn = out.Plan, true
	_, err = d.eng.ApplyCtx(t.Context(), []byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`))
	require.NoError(t, err)
	d.publishClientsLocked(time.Now())
	require.Equal(t, watchdogClientName, d.clientName(netip.MustParseAddr(watchdogOriginalIP)), "initial journal attribution")
	// Force construction (not compilation) to reject the candidate without
	// disturbing the active core or starting its wildcard listeners.
	d.cfg.Connections[0].Outbound["type"] = "invalid-test-outbound"
	return d, runner, writeARP
}

func watchdogNDMSSnapshot(hostPolicy string) ndmsSnapshot {
	return ndmsSnapshot{
		policies: []NDMSPolicy{{ID: "selected", Name: "Selected"}},
		hosts:    map[string]string{watchdogMAC: hostPolicy},
	}
}

func TestWatchdogInstallsOrdinaryAddressUpdateDespiteCoreRejection(t *testing.T) {
	d, runner, writeARP := watchdogAddressFixture(t, false)
	const before, after = watchdogOriginalIP, watchdogMovedIP
	var logs bytes.Buffer
	d.log = slog.New(slog.NewTextHandler(&logs, nil))
	generation, applies := d.eng.Generation(), runner.applyCalls
	writeARP(after)
	runner.onRestore = func(context.Context) {
		raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "clients-split.json"))
		if assert.NoError(t, err, "restore preceded publication of the moved address") {
			assert.Contains(t, string(raw), after+"/32", "restore preceded publication of the moved address")
			assert.NotContains(t, string(raw), before+"/32", "restore preceded publication of the moved address")
		}
		entries := d.Journal(journal.Audit).Find(journal.Query{Filters: map[string]string{"target": "clients"}}, nil).Entries
		if assert.Len(t, entries, 1, "restore preceded the ordinary address audit: %+v", entries) {
			assert.Equal(t, "watchdog", entries[0].Actor, "restore preceded the ordinary address audit")
			assert.Contains(t, entries[0].Details, "added: "+after, "restore preceded the ordinary address audit")
		}
	}
	d.watch(t.Context())
	runner.onRestore = nil
	require.Equal(t, applies+1, runner.applyCalls, "core rejection prevented ordinary firewall update")
	require.Contains(t, runner.restoreInput, "-s "+after+"/32", "core rejection prevented ordinary firewall update")
	require.False(t, runner.missing, "core rejection prevented ordinary firewall update")
	require.True(t, d.eng.Generation() == generation, "rejected core replaced the previous generation")
	require.Contains(t, logs.String(), "msg=\"restart sing-box\"", "watchdog did not diagnose the rejected core")
	require.Contains(t, logs.String(), "invalid-test-outbound", "watchdog did not diagnose the rejected core")
	require.Empty(t, d.clientName(netip.MustParseAddr(before)), "journal attribution did not follow installed address")
	require.Equal(t, watchdogClientName, d.clientName(netip.MustParseAddr(after)), "journal attribution did not follow installed address")
	d.watch(t.Context())
	require.Equal(t, applies+1, runner.applyCalls, "watchdog reinstalled an already published address")

	writeARP(before)
	runner.applyErr = errors.New("synthetic restore failure")
	logs.Reset()
	d.watch(t.Context())
	require.Equal(t, applies+2, runner.applyCalls, "failed ordinary update disturbed the previously installed entry jump")
	require.False(t, runner.missing, "failed ordinary update disturbed the previously installed entry jump")
	require.Contains(t, logs.String(), "msg=\"rule update\"", "firewall failure was not diagnosed")
	require.Contains(t, logs.String(), "synthetic restore failure", "firewall failure was not diagnosed")
	runner.applyErr = nil
	d.watch(t.Context())
	require.Equal(t, applies+3, runner.applyCalls, "watchdog did not retry the pending firewall with unchanged ARP")
	require.Contains(t, runner.restoreInput, "-s "+before+"/32", "watchdog did not retry the pending firewall with unchanged ARP")
	require.False(t, runner.missing, "watchdog did not retry the pending firewall with unchanged ARP")

	writeARP(after)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runner.onRestore = func(context.Context) { cancel() }
	logs.Reset()
	d.watch(ctx)
	runner.onRestore = nil
	require.ErrorIs(t, ctx.Err(), context.Canceled, "fixture did not cancel an in-flight restore")
	require.Equal(t, applies+4, runner.applyCalls, "fixture did not cancel an in-flight restore")
	require.NotContains(t, logs.String(), "msg=\"rule update\"", "canceled restore was reported as a firewall error")

	// A new ARP change while installation is pending must still use the
	// verified repair path, not an ordinary install that skips its audit.
	writeARP(before)
	d.watch(t.Context())
	entries := d.Journal(journal.Audit).Find(journal.Query{Filters: map[string]string{"target": "firewall"}}, nil).Entries
	require.Equal(t, applies+5, runner.applyCalls, "ARP change bypassed pending firewall recovery")
	require.False(t, runner.missing, "ARP change bypassed pending firewall recovery")
	require.Contains(t, runner.restoreInput, "-s "+before+"/32", "ARP change bypassed pending firewall recovery")
	require.Len(t, entries, 2, "ARP change bypassed pending firewall recovery: %+v", entries)
	require.NotNil(t, entries[0].Firewall, "ARP change bypassed pending firewall recovery: %+v", entries)
	require.Equal(t, "restored", entries[0].Firewall.Outcome, "ARP change bypassed pending firewall recovery: %+v", entries)
}

func TestWatchdogRejectsUnsafeNeighborUpdate(t *testing.T) {
	for _, failure := range []string{"changed NDMS overlay", "partial publication"} {
		t.Run(failure, func(t *testing.T) {
			ndms := failure == "changed NDMS overlay"
			d, runner, writeARP := watchdogAddressFixture(t, ndms)
			if ndms {
				// Only the projection changes; an address comparison alone
				// must not skip the core and firewall reconciliation.
				d.readNDMS = func(context.Context) (ndmsSnapshot, string) { return watchdogNDMSSnapshot(""), "" }
			} else {
				blockRuleSetDestination(t, filepath.Join(d.opt.RuleSetDir, "clients-split.json"))
				writeARP(watchdogMovedIP)
			}
			generation, applies := d.eng.Generation(), runner.applyCalls
			d.watch(t.Context())
			require.True(t, runner.missing, "unsafe update was not detached with the old core retained")
			require.Equal(t, applies, runner.applyCalls, "unsafe update was not detached with the old core retained")
			require.True(t, d.eng.Generation() == generation, "unsafe update was not detached with the old core retained")
			if ndms {
				got := d.NDMSPolicy()
				require.Equal(t, "stale", got.State, "watchdog promoted the rejected NDMS projection: %+v", got)
				require.Equal(t, ndmsRead, got.Reason, "watchdog promoted the rejected NDMS projection: %+v", got)
				rows := d.Devices()
				require.Len(t, rows, 1, "device view lost the accepted NDMS policy: %+v", rows)
				require.Equal(t, model.ModeSplit, rows[0].Mode, "device view lost the accepted NDMS policy: %+v", rows)
				require.Equal(t, "ndms", rows[0].RoutingSource, "device view lost the accepted NDMS policy: %+v", rows)
			}
			// A firewall-only notification cannot publish rejected dependencies.
			d.checkFirewallEvent(t.Context(), "netfilter_hook")
			require.True(t, runner.missing, "firewall-only event reopened interception after %s", failure)
			require.Equal(t, applies, runner.applyCalls, "firewall-only event reopened interception after %s", failure)
		})
	}
}

// watchdogStageDaemon keeps stage tests on private artifacts and a fake firewall,
// without relying on a running core or bound DNS/TCP listeners.
func watchdogStageDaemon(t *testing.T) (*Daemon, *watchdogRunner) {
	t.Helper()
	d, runner := eventDaemon(t, time.Hour)
	runner.missing, runner.applyDelay = false, 0
	d.cfg.LAN.Interface = "lan0"
	d.cfg.Intercept.Mode = model.InterceptRedirect
	d.cfg.Clients = []model.Client{{MAC: watchdogMAC, Mode: model.ModeSplit}}
	d.topology.Ingress.Interfaces = []string{"lan0"}
	d.neighbors = watchdogStageNeighbors(watchdogOriginalIP)
	return d, runner
}

func watchdogStageNeighbors(ip string) devices.Neighbors {
	return devices.Neighbors{Unique: map[string]devices.ARPBinding{
		watchdogMAC: {IP: netip.MustParseAddr(ip), Interface: "lan0"},
	}}
}

func TestWatchdogNeighborCoreStageRejectsUnsafeCandidate(t *testing.T) {
	for _, stage := range []string{"publication", "FakeIP", "inline"} {
		t.Run(stage, func(t *testing.T) {
			d, runner := watchdogStageDaemon(t)
			switch stage {
			case "FakeIP":
				d.cfg.Intercept.Mode = model.InterceptTProxy
				d.cfg.Groups = []model.Group{{Name: "Synthetic", Target: model.TargetDirect, FakeIP: true, Entries: []string{"fakeip.test"}}}
			case "inline":
				d.cfg.Clients[0].DirectSourceIPv4 = "192.0.2.78"
			}
			accepted, err := d.compileLocked(nil)
			require.NoError(t, err)
			d.plan = accepted.Plan
			previous := d.neighbors
			d.neighbors = watchdogStageNeighbors(watchdogMovedIP)
			candidate, err := d.compileConfigLocked(d.cfg, d.topology, ndmsRouting{})
			require.NoError(t, err)
			require.Nil(t, candidate.Plan.OpenWrtScope, "unexpected dependency types")
			require.Equal(t, stage == "FakeIP", candidate.Plan.FakeIP, "unexpected dependency types")
			require.Equal(t, stage == "inline", candidate.InlineClientRules, "unexpected dependency types")
			if stage == "publication" {
				blockRuleSetDestination(t, filepath.Join(d.opt.RuleSetDir, "clients-split.json"))
			}
			// Inject rejection at engine construction even if publication is
			// mistakenly bypassed. No candidate can start a listener.
			candidate.SingBox = []byte(`{"outbounds":[{"type":"invalid-test-outbound"}]}`)
			d.mu.Lock()
			proceed := d.applyWatchdogNeighborCoreLocked(t.Context(), candidate, previous, false)
			d.mu.Unlock()
			require.False(t, proceed, "unsafe %s candidate escaped dependency retry", stage)
			require.True(t, d.dependenciesPending, "unsafe %s candidate escaped dependency retry", stage)
			rows := d.Devices()
			require.Len(t, rows, 1, "unsafe candidate replaced the accepted neighbor view: %+v", rows)
			require.Equal(t, watchdogOriginalIP, rows[0].IP, "unsafe candidate replaced the accepted neighbor view: %+v", rows)
			require.Equal(t, 0, runner.applyCalls, "wrong interception outcome after %s rejection", stage)
			require.Equal(t, stage != "inline", runner.missing, "wrong interception outcome after %s rejection", stage)
		})
	}
}

func TestWatchdogCompileRejectionSchedulesNeighborRetry(t *testing.T) {
	for _, tc := range []struct {
		name        string
		err         error
		wantRestore bool
	}{
		{name: "invalid candidate", err: errors.New("synthetic compile failure")},
		{name: "rule budget", err: compile.ErrIngressRuleBudget, wantRestore: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, runner := watchdogStageDaemon(t)
			d.plan = netfilter.Plan{Mode: model.InterceptRedirect, Interfaces: []string{"lan0"}, TCPPort: 15080}
			runner.missing = true
			d.mu.Lock()
			d.rejectWatchdogNeighborCompileLocked(t.Context(), tc.err)
			d.mu.Unlock()
			require.True(t, d.neighborUpdatePending, "compile rejection did not schedule an ARP retry")
			if tc.wantRestore {
				require.Equal(t, 1, runner.applyCalls, "budget rejection did not repair the unchanged accepted plan")
				require.False(t, runner.missing, "budget rejection did not repair the unchanged accepted plan")
				require.Equal(t, d.plan.Render(), runner.restoreInput, "budget rejection did not repair the unchanged accepted plan")
			} else {
				require.Equal(t, 0, runner.applyCalls, "ordinary compile rejection unexpectedly restored interception")
				require.True(t, runner.missing, "ordinary compile rejection unexpectedly restored interception")
			}
		})
	}
}

func TestWatchdogNDMSInstallStageRetainsAcceptedPlanOnFailure(t *testing.T) {
	d, runner := watchdogStageDaemon(t)
	d.cfg.NDMSPolicy = "selected"
	d.cfg.Clients[0].Mode = model.ModeInherit
	d.cfg.Networks = []model.Network{{CIDR: "192.0.2.0/24", Mode: model.ModeSplit}}
	d.ndms.observe(watchdogNDMSSnapshot("selected"), "")
	d.ndms.accepted, _ = d.ndms.candidate(d.cfg)
	accepted, err := d.compileLocked(nil)
	require.NoError(t, err)
	d.plan = accepted.Plan
	previous := d.neighbors
	d.neighbors = watchdogStageNeighbors(watchdogMovedIP)
	d.ndms.observe(watchdogNDMSSnapshot(""), "")
	routing, changed := d.ndms.candidate(d.cfg)
	require.True(t, changed, "fixture did not withdraw the selected device")
	candidate, err := d.compileConfigLocked(d.cfg, d.topology, routing)
	require.NoError(t, err)
	require.NoError(t, d.publishCompiledLocked(candidate))
	runner.applyErr = errors.New("synthetic NDMS firewall install failure")
	d.mu.Lock()
	d.commitWatchdogNeighborPlanLocked(t.Context(), candidate.Plan, previous, routing, true, true)
	d.mu.Unlock()
	require.Equal(t, 1, runner.applyCalls, "rejected overlay was not attempted then detached")
	require.True(t, runner.missing, "rejected overlay was not attempted then detached")
	require.Contains(t, runner.restoreInput, "-s "+watchdogMovedIP+"/32 -j RETURN", "rejected overlay was not attempted then detached")
	require.Equal(t, accepted.Plan.Render(), d.plan.Render(), "failed install did not restore the accepted plan for retry")
	require.True(t, d.planPending, "failed install did not restore the accepted plan for retry")
	require.True(t, d.dependenciesPending, "failed install did not restore the accepted plan for retry")
	rows := d.Devices()
	require.Len(t, rows, 1, "failed install promoted the rejected neighbor or NDMS policy: %+v", rows)
	require.Equal(t, watchdogOriginalIP, rows[0].IP, "failed install promoted the rejected neighbor or NDMS policy: %+v", rows)
	require.Equal(t, "ndms", rows[0].RoutingSource, "failed install promoted the rejected neighbor or NDMS policy: %+v", rows)
	require.Equal(t, model.ModeSplit, rows[0].Mode, "failed install promoted the rejected neighbor or NDMS policy: %+v", rows)
}
