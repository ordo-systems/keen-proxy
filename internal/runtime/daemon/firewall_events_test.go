package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
)

func eventDaemon(t *testing.T, interval time.Duration) (*Daemon, *watchdogRunner) {
	t.Helper()
	arp := filepath.Join(t.TempDir(), "arp")
	if err := os.WriteFile(arp, []byte("IP address HW type Flags HW address Mask Device\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runner := &watchdogRunner{missing: true, applyDelay: 5 * time.Millisecond}
	d := New(Options{ARPPath: arp, RuleSetDir: t.TempDir(), WatchInterval: interval, Firewall: &netfilter.Firewall{Run: runner, IPTables: "iptables", Restore: "iptables-restore"}})
	d.readTopology = func(cfg *model.Config) (topology.Topology, error) {
		return topology.Topology{Ingress: topology.IngressSelection{Interfaces: cfg.LAN.IngressInterfaces()}}, nil
	}
	d.cfg = &model.Config{}
	d.cfg.Defaults()
	d.plan = netfilter.Plan{Mode: model.InterceptTProxy, Interfaces: d.cfg.LAN.IngressInterfaces()}
	d.planOn = true
	return d, runner
}

func TestFirewallEventRecoversBeforePolling(t *testing.T) {
	t.Run("NDM", func(t *testing.T) {
		testFirewallEventRecovery(t, (*Daemon).NotifyFirewallChange, "netfilter_hook")
	})
	t.Run("firewall4", func(t *testing.T) {
		testFirewallEventRecovery(t, (*Daemon).NotifyFW4Change, "fw4_event")
	})
}

func TestHealthyLegacyFirewallRecordsFW4Check(t *testing.T) {
	ctx := t.Context()
	d, runner := eventDaemon(t, time.Hour)
	d.runCtx = ctx
	d.cfg.Intercept.Mode = model.InterceptRedirect
	d.plan.Mode = model.InterceptRedirect
	runner.missing = false
	if got := d.FirewallStatus(ctx); got.Backend != model.FirewallBackendIPTables || got.State != "active" || got.LastReconcile != nil {
		t.Fatalf("expected healthy iptables rules before the first reconciliation: %+v", got)
	}

	notifyAndCheckFW4(t, d)
	if got := d.FirewallStatus(ctx); got.State != "active" || got.LastReconcile == nil || runner.applyCalls != 0 {
		t.Fatalf("healthy fw4 check should record a reconciliation without reinstalling: state=%s lastReconcile=%v restores=%d",
			got.State, got.LastReconcile, runner.applyCalls)
	}
}

// notifyAndCheckFW4 consumes the synchronous notification without a watchdog goroutine.
func notifyAndCheckFW4(t *testing.T, d *Daemon) {
	t.Helper()
	d.NotifyFW4Change()
	select {
	case trigger := <-d.firewallWake:
		d.checkFirewallEvent(t.Context(), trigger)
	default:
		t.Fatal("NotifyFW4Change did not queue a firewall check")
	}
}

func testFirewallEventRecovery(t *testing.T, notify func(*Daemon), trigger string) {
	t.Helper()
	d, _ := eventDaemon(t, time.Hour)
	var logs bytes.Buffer
	d.log = slog.New(slog.NewTextHandler(&logs, nil))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); d.runWatchdog(ctx) }()
	defer func() { cancel(); <-done }()
	notify(d)
	deadline := time.After(time.Second)
	for {
		d.mu.Lock()
		restored := d.restored
		d.mu.Unlock()
		if restored == 1 {
			assertFirewallTrigger(t, d, trigger)
			if logs.Len() != 0 {
				t.Fatalf("event recovery duplicated into system log: %s", logs.String())
			}
			return
		}
		select {
		case <-deadline:
			t.Fatal("event did not repair firewall before polling")
		case <-time.After(time.Millisecond):
		}
	}
}

func TestWatchdogRecoversWithoutEventSource(t *testing.T) {
	d, _ := eventDaemon(t, 5*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); d.runWatchdog(ctx) }()
	defer func() { cancel(); <-done }()
	deadline := time.After(time.Second)
	for {
		d.mu.Lock()
		restored := d.restored
		d.mu.Unlock()
		if restored == 1 {
			assertFirewallTrigger(t, d, "watchdog")
			return
		}
		select {
		case <-deadline:
			t.Fatal("polling fallback did not repair firewall")
		case <-time.After(time.Millisecond):
		}
	}
}

// Read the public journal representation, including zero/absent timing semantics.
func assertFirewallTrigger(t *testing.T, d *Daemon, want string) {
	t.Helper()
	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	if len(entries) != 1 {
		t.Fatalf("expected one recovery event, got %+v", entries)
	}
	raw, err := json.Marshal(entries[0])
	if err != nil {
		t.Fatal(err)
	}
	var event struct {
		Firewall struct {
			Trigger    string `json:"trigger"`
			DurationMS *int64 `json:"duration_ms"`
		}
	}
	if err := json.Unmarshal(raw, &event); err != nil {
		t.Fatal(err)
	}
	if event.Firewall.Trigger != want || event.Firewall.DurationMS == nil || *event.Firewall.DurationMS < 5 {
		t.Fatalf("missing trigger or measured recovery duration: %s", raw)
	}
}

func TestFirewallNotificationsDoNotBlockWithoutConsumer(t *testing.T) {
	d, _ := eventDaemon(t, time.Hour)
	done := make(chan struct{})
	go func() {
		for i := 0; i < 10000; i++ {
			d.NotifyFirewallChange()
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("event producer blocked")
	}
}

func TestFirewallEventDoesNotInstallAfterCancellation(t *testing.T) {
	d, _ := eventDaemon(t, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d.NotifyFirewallChange()
	d.runWatchdog(ctx)
	if d.restored != 0 {
		t.Fatal("canceled daemon restored firewall")
	}
}

func TestFirewallEventLeavesStoppedInterceptionAlone(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	d.planOn = false
	d.checkFirewallEvent(context.Background(), "netfilter_hook")
	if d.restored != 0 || !runner.missing {
		t.Fatal("event reinstalled stopped interception")
	}
}
