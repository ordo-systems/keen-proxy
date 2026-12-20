package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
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
		t.Fatal("canceled watchdog did not return after releasing the management lock")
	}
	if !polledWhileLocked {
		t.Fatal("management lock prevented NDMS discovery")
	}
	if status := d.NDMSPolicy(); status.State != "ready" || !slices.Equal(status.Policies, accepted) {
		t.Fatalf("canceled discovery replaced the previous catalog: %+v", status)
	}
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
		if !runner.missing {
			t.Error("management readiness preceded removal of stale interception")
		}
	}
	d.watch(t.Context())
	d.watch(t.Context())

	if status := d.NDMSPolicy(); status.State != "ready" || !slices.Equal(status.Policies, policies) {
		t.Fatalf("management-only watchdog did not publish discovery: %+v", status)
	}
	if ready != 1 || runner.applyCalls != 0 || !runner.missing {
		t.Fatalf("management-only cleanup did not remove interception once: ready=%d restores=%d missing=%t",
			ready, runner.applyCalls, runner.missing)
	}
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
	if !slices.Equal(interfaces, []string{"previous-lan", "previous-lan"}) || runner.applyCalls != 0 {
		t.Fatalf("watchdog bypassed the pending rollback: topology=%v restores=%d", interfaces, runner.applyCalls)
	}
	if count := strings.Count(logs.String(), "msg=\"retry previous configuration\""); count != 2 {
		t.Fatalf("missing diagnostics for unavailable rollback topology: %s", &logs)
	}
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
		if err := os.WriteFile(d.opt.ARPPath, []byte(rows), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeARP(watchdogOriginalIP)
	d.cfg = cfg
	d.live.Store(cfg)
	d.topology.Ingress.Interfaces = []string{"lan0"}
	d.neighbors = d.readNeighbors(d.topology.Ingress.Interfaces, false)
	out, err := d.compileLocked(nil)
	if err != nil {
		t.Fatal(err)
	}
	d.plan, d.planOn = out.Plan, true
	if _, err := d.eng.ApplyCtx(t.Context(), []byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`)); err != nil {
		t.Fatal(err)
	}
	d.publishClientsLocked(time.Now())
	if got := d.clientName(netip.MustParseAddr(watchdogOriginalIP)); got != watchdogClientName {
		t.Fatalf("initial journal attribution = %q, want %q", got, watchdogClientName)
	}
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
		if err != nil || !bytes.Contains(raw, []byte(after+"/32")) || bytes.Contains(raw, []byte(before+"/32")) {
			t.Errorf("restore preceded publication of the moved address: %s (%v)", raw, err)
		}
		entries := d.Journal(journal.Audit).Find(journal.Query{Filters: map[string]string{"target": "clients"}}, nil).Entries
		if len(entries) != 1 || entries[0].Actor != "watchdog" ||
			!strings.Contains(entries[0].Details, "added: "+after) {
			t.Errorf("restore preceded the ordinary address audit: %+v", entries)
		}
	}
	d.watch(t.Context())
	runner.onRestore = nil
	if runner.applyCalls != applies+1 || !strings.Contains(runner.restoreInput, "-s "+after+"/32") || runner.missing {
		t.Fatalf("core rejection prevented ordinary firewall update: applies=%d, missing=%t\n%s",
			runner.applyCalls-applies, runner.missing, runner.restoreInput)
	}
	if d.eng.Generation() != generation {
		t.Fatal("rejected core replaced the previous generation")
	}
	if !strings.Contains(logs.String(), "msg=\"restart sing-box\"") || !strings.Contains(logs.String(), "invalid-test-outbound") {
		t.Fatalf("watchdog did not diagnose the rejected core: %s", &logs)
	}
	if old, moved := d.clientName(netip.MustParseAddr(before)), d.clientName(netip.MustParseAddr(after)); old != "" || moved != watchdogClientName {
		t.Fatalf("journal attribution did not follow installed address: old=%q moved=%q", old, moved)
	}
	d.watch(t.Context())
	if runner.applyCalls != applies+1 {
		t.Fatal("watchdog reinstalled an already published address")
	}

	writeARP(before)
	runner.applyErr = errors.New("synthetic restore failure")
	logs.Reset()
	d.watch(t.Context())
	if runner.applyCalls != applies+2 || runner.missing {
		t.Fatal("failed ordinary update disturbed the previously installed entry jump")
	}
	if !strings.Contains(logs.String(), "msg=\"rule update\"") || !strings.Contains(logs.String(), "synthetic restore failure") {
		t.Fatalf("firewall failure was not diagnosed: %s", &logs)
	}
	runner.applyErr = nil
	d.watch(t.Context())
	if runner.applyCalls != applies+3 || !strings.Contains(runner.restoreInput, "-s "+before+"/32") || runner.missing {
		t.Fatalf("watchdog did not retry the pending firewall with unchanged ARP: applies=%d, missing=%t\n%s",
			runner.applyCalls-applies, runner.missing, runner.restoreInput)
	}

	writeARP(after)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runner.onRestore = func(context.Context) { cancel() }
	logs.Reset()
	d.watch(ctx)
	runner.onRestore = nil
	if ctx.Err() != context.Canceled || runner.applyCalls != applies+4 {
		t.Fatal("fixture did not cancel an in-flight restore")
	}
	if strings.Contains(logs.String(), "msg=\"rule update\"") {
		t.Fatalf("canceled restore was reported as a firewall error: %s", &logs)
	}

	// A new ARP change while installation is pending must still use the
	// verified repair path, not an ordinary install that skips its audit.
	writeARP(before)
	d.watch(t.Context())
	entries := d.Journal(journal.Audit).Find(journal.Query{Filters: map[string]string{"target": "firewall"}}, nil).Entries
	if runner.applyCalls != applies+5 || runner.missing || !strings.Contains(runner.restoreInput, "-s "+before+"/32") ||
		len(entries) != 2 || entries[0].Firewall == nil || entries[0].Firewall.Outcome != "restored" {
		t.Fatalf("ARP change bypassed pending firewall recovery: applies=%d missing=%t audit=%+v",
			runner.applyCalls-applies, runner.missing, entries)
	}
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
			if !runner.missing || runner.applyCalls != applies || d.eng.Generation() != generation {
				t.Fatalf("unsafe update was not detached with the old core retained: missing=%t applies=%d",
					runner.missing, runner.applyCalls-applies)
			}
			if ndms {
				if got := d.NDMSPolicy(); got.State != "stale" || got.Reason != ndmsRead {
					t.Fatalf("watchdog promoted the rejected NDMS projection: %+v", got)
				}
				if rows := d.Devices(); len(rows) != 1 || rows[0].Mode != model.ModeSplit || rows[0].RoutingSource != "ndms" {
					t.Fatalf("device view lost the accepted NDMS policy: %+v", rows)
				}
			}
			// A firewall-only notification cannot publish rejected dependencies.
			d.checkFirewallEvent(t.Context(), "netfilter_hook")
			if !runner.missing || runner.applyCalls != applies {
				t.Fatalf("firewall-only event reopened interception after %s: missing=%t applies=%d",
					failure, runner.missing, runner.applyCalls-applies)
			}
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
			if err != nil {
				t.Fatal(err)
			}
			d.plan = accepted.Plan
			previous := d.neighbors
			d.neighbors = watchdogStageNeighbors(watchdogMovedIP)
			candidate, err := d.compileConfigLocked(d.cfg, d.topology, ndmsRouting{})
			if err != nil {
				t.Fatal(err)
			}
			if candidate.Plan.OpenWrtScope != nil || candidate.Plan.FakeIP != (stage == "FakeIP") ||
				candidate.InlineClientRules != (stage == "inline") {
				t.Fatalf("unexpected dependency types: scoped=%t FakeIP=%t inline=%t",
					candidate.Plan.OpenWrtScope != nil, candidate.Plan.FakeIP, candidate.InlineClientRules)
			}
			if stage == "publication" {
				blockRuleSetDestination(t, filepath.Join(d.opt.RuleSetDir, "clients-split.json"))
			}
			// Inject rejection at engine construction even if publication is
			// mistakenly bypassed. No candidate can start a listener.
			candidate.SingBox = []byte(`{"outbounds":[{"type":"invalid-test-outbound"}]}`)
			d.mu.Lock()
			proceed := d.applyWatchdogNeighborCoreLocked(t.Context(), candidate, previous, false)
			d.mu.Unlock()
			if proceed || !d.dependenciesPending {
				t.Fatalf("unsafe %s candidate escaped dependency retry: proceed=%t pending=%t", stage, proceed, d.dependenciesPending)
			}
			if rows := d.Devices(); len(rows) != 1 || rows[0].IP != watchdogOriginalIP {
				t.Fatalf("unsafe candidate replaced the accepted neighbor view: %+v", rows)
			}
			if runner.applyCalls != 0 || runner.missing != (stage != "inline") {
				t.Fatalf("wrong interception outcome after %s rejection: restore calls=%d detached=%t", stage, runner.applyCalls, runner.missing)
			}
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
			if !d.neighborUpdatePending {
				t.Fatal("compile rejection did not schedule an ARP retry")
			}
			if tc.wantRestore {
				if runner.applyCalls != 1 || runner.missing || runner.restoreInput != d.plan.Render() {
					t.Fatal("budget rejection did not repair the unchanged accepted plan")
				}
			} else if runner.applyCalls != 0 || !runner.missing {
				t.Fatal("ordinary compile rejection unexpectedly restored interception")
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
	if err != nil {
		t.Fatal(err)
	}
	d.plan = accepted.Plan
	previous := d.neighbors
	d.neighbors = watchdogStageNeighbors(watchdogMovedIP)
	d.ndms.observe(watchdogNDMSSnapshot(""), "")
	routing, changed := d.ndms.candidate(d.cfg)
	if !changed {
		t.Fatal("fixture did not withdraw the selected device")
	}
	candidate, err := d.compileConfigLocked(d.cfg, d.topology, routing)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.publishCompiledLocked(candidate); err != nil {
		t.Fatal(err)
	}
	runner.applyErr = errors.New("synthetic NDMS firewall install failure")
	d.mu.Lock()
	d.commitWatchdogNeighborPlanLocked(t.Context(), candidate.Plan, previous, routing, true, true)
	d.mu.Unlock()
	if runner.applyCalls != 1 || !runner.missing || !strings.Contains(runner.restoreInput, "-s "+watchdogMovedIP+"/32 -j RETURN") {
		t.Fatalf("rejected overlay was not attempted then detached: calls=%d detached=%t\n%s",
			runner.applyCalls, runner.missing, runner.restoreInput)
	}
	if d.plan.Render() != accepted.Plan.Render() || !d.planPending || !d.dependenciesPending {
		t.Fatalf("failed install did not restore the accepted plan for retry: firewall=%t dependencies=%t", d.planPending, d.dependenciesPending)
	}
	if rows := d.Devices(); len(rows) != 1 || rows[0].IP != watchdogOriginalIP ||
		rows[0].RoutingSource != "ndms" || rows[0].Mode != model.ModeSplit {
		t.Fatalf("failed install promoted the rejected neighbor or NDMS policy: %+v", rows)
	}
}
