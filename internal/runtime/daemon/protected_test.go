package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

func TestTopologyReadFailureQueuesSameIngressRollback(t *testing.T) {
	t.Run("detach confirmed", func(t *testing.T) { testTopologyReadFailureQueuesSameIngressRollback(t, false) })
	t.Run("detach failed", func(t *testing.T) { testTopologyReadFailureQueuesSameIngressRollback(t, true) })
}

func testTopologyReadFailureQueuesSameIngressRollback(t *testing.T, denyDetach bool) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "192.168.7.0/24", Mode: model.ModeSplit}}
	runner := &topologyDetachRunner{watchdogRunner: &watchdogRunner{missing: true}}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)

	rollbackErr := errors.New("rollback route dump interrupted")
	reads := 0
	d.readTopology = func(*model.Config) (netfilter.Topology, error) {
		reads++
		switch {
		case reads == 2:
			return netfilter.Topology{ProtectedPrefixes: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/24")}}, nil
		case reads == 3 && !denyDetach:
			return netfilter.Topology{}, rollbackErr
		default:
			return netfilter.Topology{ProtectedPrefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}, nil
		}
	}
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	draft := d.Config()
	draft.DNS.BypassSources = []string{"192.168.7.53"}
	runner.applyErr, runner.applyErrAt = errors.New("reject draft firewall"), 2
	runner.denyDetach = denyDetach
	err := d.Apply(ctx, draft)
	if !errors.Is(err, runner.applyErr) || !errors.Is(err, errInstallInterception) ||
		!strings.Contains(err.Error(), "rollback failed") ||
		strings.Contains(err.Error(), "detach failed") != denyDetach ||
		strings.Contains(err.Error(), runner.applyErr.Error()) || strings.Contains(err.Error(), rollbackErr.Error()) ||
		strings.Contains(err.Error(), "xtables lock is busy") {
		t.Errorf("draft Apply returned unexpected rollback error: %v", err)
	}
	wantReads := 3
	if denyDetach {
		wantReads = 2 // Rollback stops at the still-failing detach before reading topology.
	}
	if reads != wantReads || d.rollbackPending == nil || d.planOn != denyDetach || d.planPending ||
		d.planDetachPending != denyDetach || runner.missing == denyDetach || len(d.Config().DNS.BypassSources) != 0 {
		t.Fatal("failed rollback read did not retain previous configuration and correct detach state")
	}
	runner.denyDetach = false
	d.checkFirewallEvent(ctx, "netfilter_hook")
	if runner.applyCalls != 2 {
		t.Fatal("firewall hook retried an unprepared draft")
	}
	d.watch(ctx)
	if d.rollbackPending != nil || !d.Status(ctx).Firewall || runner.applyCalls != 3 ||
		!strings.Contains(runner.restoreInput, "-d 192.0.2.0/24 -j RETURN") ||
		strings.Contains(runner.restoreInput, "198.18.0.0/24") {
		t.Fatal("watchdog did not install freshly observed protection for the previous configuration")
	}
}

func TestTopologyPreflightRetainsPendingPlan(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	d.planPending = true
	readErr := errors.New("route feed unavailable")
	d.readTopology = func(*model.Config) (netfilter.Topology, error) { return netfilter.Topology{}, readErr }
	if err := d.Apply(t.Context(), d.Config()); !errors.Is(err, readErr) {
		t.Fatalf("Apply returned %v, want route error", err)
	}
	if !d.planPending || !d.planOn || d.rollbackPending != nil || runner.applyCalls != 0 {
		t.Fatal("topology preflight disturbed the pending firewall plan")
	}
}

type topologyDetachRunner struct {
	*watchdogRunner
	denyDetach bool
	deletions  int
}

func (r *topologyDetachRunner) Run(ctx context.Context, input, name string, args ...string) error {
	if name == "iptables" && len(args) > 3 && args[3] == "-D" {
		r.deletions++
		if r.denyDetach {
			return errors.New("xtables lock is busy")
		}
	}
	return r.watchdogRunner.Run(ctx, input, name, args...)
}

func TestTopologyFailureRetriesUnconfirmedDetach(t *testing.T) {
	ctx := t.Context()
	d, base := eventDaemon(t, time.Hour)
	base.missing = false
	runner := &topologyDetachRunner{watchdogRunner: base, denyDetach: true}
	d.opt.Firewall.Run = runner
	unavailable := true
	d.readTopology = func(*model.Config) (netfilter.Topology, error) {
		if unavailable {
			return netfilter.Topology{}, errors.New("route feed unavailable")
		}
		return netfilter.Topology{}, nil
	}

	d.watch(ctx)
	if !d.planDetachPending || !d.planOn || !d.planPending || d.Status(ctx).Firewall || base.missing || runner.applyCalls != 0 {
		t.Fatal("failed detach hid residual jumps or exposed a stale plan as healthy")
	}
	runner.denyDetach = false
	d.checkFirewallEvent(ctx, "netfilter_hook")
	if d.planDetachPending || d.planOn || !d.planPending || !base.missing || runner.applyCalls != 0 {
		t.Fatal("firewall hook did not finish detaching or reinstalled without fresh topology")
	}
	deletions := runner.deletions
	d.watch(ctx)
	if runner.deletions != deletions || runner.applyCalls != 0 {
		t.Fatal("watchdog mutated confirmed-detached rules without a topology snapshot")
	}
	unavailable = false
	d.watch(ctx)
	if !d.Status(ctx).Firewall || runner.applyCalls != 1 {
		t.Fatal("watchdog did not restore interception after fresh topology became available")
	}
}

func TestUnavailableTopologyDetachesResidualStartupJumps(t *testing.T) {
	holdMemoryLimit(t)
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, quietConfig(t)), runner)
	t.Cleanup(d.shutdown)
	d.readTopology = func(*model.Config) (netfilter.Topology, error) {
		return netfilter.Topology{}, errors.New("route feed unavailable")
	}
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked == nil || !runner.missing || runner.applyCalls != 0 || d.Status(t.Context()).Firewall {
		t.Fatalf("startup with unreadable topology did not detach residual rules and park interception: blocked=%t err=%v", blocked != nil, err)
	}
}

func TestRouterDNSRequiresTopologyOnlyForEnabledMembers(t *testing.T) {
	cfg := &model.Config{
		Connections: []model.Connection{
			{ID: "proxy", Type: model.ConnSingBox, Fallback: "carrier", Outbound: map[string]any{
				"type": "socks", "server": "192.0.2.1", "server_port": 1080,
			}},
			{ID: "carrier", Type: model.ConnSingBox, Disabled: true, Outbound: map[string]any{
				"type": "direct", "bind_interface": "wg-test",
			}},
		},
	}
	cfg.Defaults()
	cfg.DNS.Route, cfg.DNS.Connection, cfg.DNS.Failure = "connection", "proxy", "strict"
	cfg.DNS.Upstreams = []string{"tls://192.0.2.53"}
	missing := func(string) bool { return false }
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDNSRouterVPN(cfg, missing); err != nil {
		t.Fatalf("disabled fallback must not require topology: %v", err)
	}
	cfg.Connections[1].Disabled = false
	if err := ValidateDNSRouterVPN(cfg, missing); err == nil {
		t.Fatal("enabled but unselected fallback must require topology")
	}
	cfg.Connections[1].Disabled = true
	cfg.LAN.WAN = "wg-test"
	if err := cfg.Validate(); err == nil {
		t.Fatal("disabled fallback must still reject WAN in static validation")
	}
}

func TestSavedRouterDNSDistinguishesWrongDeviceFromMissingTunnel(t *testing.T) {
	holdMemoryLimit(t)
	links, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var loopback string
	for _, link := range links {
		if link.Flags&net.FlagLoopback != 0 {
			loopback = link.Name
			break
		}
	}
	if loopback == "" {
		t.Fatal("test requires a loopback interface")
	}
	for _, tc := range []struct {
		device string
		block  bool
	}{{loopback, true}, {"kp-no-wg-test", false}} {
		t.Run(tc.device, func(t *testing.T) {
			cfg := quietConfig(t)
			cfg.Connections = []model.Connection{{
				ID: "router-vpn", Name: "Router VPN", Type: model.ConnSingBox,
				Outbound: map[string]any{"type": "direct", "bind_interface": tc.device},
			}}
			cfg.DNS.Route, cfg.DNS.Connection = "connection", "router-vpn"
			cfg.DNS.Upstreams = []string{"https://192.0.2.53/dns-query"}
			runner := &watchdogRunner{}
			d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
			t.Cleanup(d.shutdown)
			d.mu.Lock()
			blocked, err := d.startLocked(t.Context(), d.applyLocked)
			d.mu.Unlock()
			if err != nil || (blocked != nil) != tc.block || d.Status(t.Context()).Firewall == tc.block {
				t.Fatalf("unexpected startup: rejected=%t, want %t; err=%v", blocked != nil, tc.block, err)
			}
			if tc.block {
				err := d.RetrySavedTProxy(t.Context())
				if err == nil || !strings.Contains(err.Error(), "not a verified outbound VPN") || d.Status(t.Context()).Firewall {
					t.Fatalf("recovery activated a known non-VPN interface: %v", err)
				}
			}
		})
	}
}

const budgetClientMAC = "02:00:00:00:00:01"

func oversizedIngressARP(t *testing.T) string {
	t.Helper()
	var arp strings.Builder
	arp.WriteString("IP address HW type Flags HW address Mask Device\n")
	for i := range 8300 {
		fmt.Fprintf(&arp, "198.18.%d.%d 0x1 0x2 %s * br0\n", i/256, i%256, budgetClientMAC)
	}
	path := filepath.Join(t.TempDir(), "arp")
	if err := os.WriteFile(path, []byte(arp.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestIngressBudgetKeepsManagementAvailableOnStartup(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.Intercept.Mode = model.InterceptRedirect
	cfg.Clients = []model.Client{{MAC: budgetClientMAC, Mode: model.ModeOff}}
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "198.18.0.0/15", Mode: model.ModeSplit}}
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	d.opt.ARPPath = oversizedIngressARP(t)
	d.readTopology = func(*model.Config) (netfilter.Topology, error) { return netfilter.Topology{}, nil }
	t.Cleanup(d.shutdown)

	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), func(ctx context.Context, cfg *model.Config) error {
		err := d.applyProtectedLocked(ctx, cfg, netfilter.Topology{}, ndmsRouting{}, true)
		if !errors.Is(err, compile.ErrIngressRuleBudget) {
			t.Errorf("startup activation returned %v, want budget rejection", err)
		}
		return err
	})
	d.mu.Unlock()
	if err != nil || blocked == nil || !runner.missing || runner.applyCalls != 0 ||
		d.Status(t.Context()).Firewall || d.Config().LAN.Interface != "br0" {
		t.Fatalf("oversized plan did not detach residual rules and leave management available: blocked=%t err=%v", blocked != nil, err)
	}
}

func TestIngressBudgetWatchdogRepairsLastAcceptedPlan(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	d.cfg = quietConfig(t)
	d.cfg.LAN.Interface = "br0"
	d.cfg.LAN.AdditionalInterfaces = []string{"br1"}
	d.cfg.DNS.Listen = "0.0.0.0:0"
	d.cfg.Intercept.Mode = model.InterceptRedirect
	d.cfg.Clients = []model.Client{{MAC: budgetClientMAC, Mode: model.ModeOff}}
	d.cfg.Networks = []model.Network{{Name: "LAN", CIDR: "198.18.0.0/15", Mode: model.ModeSplit}}
	d.opt.ARPPath = oversizedIngressARP(t)
	d.readTopology = func(*model.Config) (netfilter.Topology, error) { return netfilter.Topology{}, nil }
	d.plan.Interfaces = d.cfg.LAN.IngressInterfaces()
	accepted := d.plan.Render()

	d.watch(t.Context())
	if !d.neighborUpdatePending || runner.missing || runner.applyCalls != 1 || runner.restoreInput != accepted {
		t.Fatal("watchdog did not repair the last accepted firewall plan after rejecting the oversized neighbor snapshot")
	}

	// Apply with the same ingress must not accept the stale neighbor snapshot.
	draft := *d.cfg
	if err := d.Apply(t.Context(), &draft); !errors.Is(err, compile.ErrIngressRuleBudget) {
		t.Fatalf("same-ingress Apply returned %v, want budget rejection", err)
	}
	if runner.applyCalls != 1 || d.plan.Render() != accepted || !d.neighborUpdatePending {
		t.Fatal("rejected same-ingress Apply disturbed the last accepted firewall plan")
	}
}

func TestIngressBudgetRejectsApplyWithoutReplacingAcceptedPlan(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	d.readTopology = func(*model.Config) (netfilter.Topology, error) { return netfilter.Topology{}, nil }
	d.opt.ARPPath = oversizedIngressARP(t)
	draft := quietConfig(t)
	draft.LAN.Interface = "br0"
	draft.LAN.AdditionalInterfaces = []string{"br1"}
	draft.DNS.Listen = "0.0.0.0:0"
	draft.Intercept.Mode = model.InterceptRedirect
	draft.Clients = []model.Client{{MAC: budgetClientMAC, Mode: model.ModeOff}}
	draft.Networks = []model.Network{{Name: "LAN", CIDR: "198.18.0.0/15", Mode: model.ModeSplit}}
	accepted, plan := d.cfg, d.plan.Render()

	if err := d.Apply(t.Context(), draft); !errors.Is(err, compile.ErrIngressRuleBudget) {
		t.Fatalf("Apply returned %v, want budget rejection", err)
	}
	if d.cfg != accepted || d.plan.Render() != plan || !d.planOn || runner.applyCalls != 0 {
		t.Fatal("rejected draft changed the accepted configuration or firewall plan")
	}
}
