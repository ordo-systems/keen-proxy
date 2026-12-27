package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		reads++
		switch {
		case reads == 2:
			return topology.Topology{ProtectedPrefixes: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/24")}}, nil
		case reads == 3 && !denyDetach:
			return topology.Topology{}, rollbackErr
		default:
			return topology.Topology{ProtectedPrefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}, nil
		}
	}
	require.NoError(t, d.Apply(ctx, cfg))
	draft := d.Config()
	draft.DNS.BypassSources = []string{"192.168.7.53"}
	runner.applyErr, runner.applyErrAt = errors.New("reject draft firewall"), 2
	runner.denyDetach = denyDetach
	err := d.Apply(ctx, draft)
	if assert.Error(t, err) {
		assert.ErrorIs(t, err, runner.applyErr)
		assert.ErrorIs(t, err, errInstallInterception)
		assert.ErrorContains(t, err, "rollback failed")
		assert.Equal(t, denyDetach, strings.Contains(err.Error(), "detach failed"), "draft Apply rollback error: %v", err)
		assert.NotContains(t, err.Error(), runner.applyErr.Error())
		assert.NotContains(t, err.Error(), rollbackErr.Error())
		assert.NotContains(t, err.Error(), "xtables lock is busy")
	}
	wantReads := 3
	if denyDetach {
		wantReads = 2 // Rollback stops at the still-failing detach before reading topology.
	}
	require.Equal(t, wantReads, reads, "failed rollback read did not retain previous configuration and correct detach state")
	require.NotNil(t, d.apply.rollbackPending)
	require.Equal(t, denyDetach, d.planOn)
	require.False(t, d.planPending)
	require.Equal(t, denyDetach, d.planDetachPending)
	require.NotEqual(t, denyDetach, runner.missing)
	require.Empty(t, d.Config().DNS.BypassSources)
	runner.denyDetach = false
	d.checkFirewallEvent(ctx, "netfilter_hook")
	require.Equal(t, 2, runner.applyCalls, "firewall hook retried an unprepared draft")
	d.watch(ctx)
	require.Nil(t, d.apply.rollbackPending, "watchdog did not install freshly observed protection for the previous configuration")
	require.True(t, d.Status(ctx).Firewall)
	require.Equal(t, 3, runner.applyCalls)
	require.Contains(t, runner.restoreInput, "-d 192.0.2.0/24 -j RETURN")
	require.NotContains(t, runner.restoreInput, "198.18.0.0/24")
}

func TestTopologyPreflightRetainsPendingPlan(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	d.planPending = true
	readErr := errors.New("route feed unavailable")
	d.readTopology = func(*model.Config) (topology.Topology, error) { return topology.Topology{}, readErr }
	require.ErrorIs(t, d.Apply(t.Context(), d.Config()), readErr, "Apply should return route error")
	require.True(t, d.planPending, "topology preflight disturbed the pending firewall plan")
	require.True(t, d.planOn)
	require.Nil(t, d.apply.rollbackPending)
	require.Zero(t, runner.applyCalls)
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
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		if unavailable {
			return topology.Topology{}, errors.New("route feed unavailable")
		}
		return topology.Topology{}, nil
	}

	d.watch(ctx)
	require.True(t, d.planDetachPending, "failed detach hid residual jumps or exposed a stale plan as healthy")
	require.True(t, d.planOn)
	require.True(t, d.planPending)
	require.False(t, d.Status(ctx).Firewall)
	require.False(t, base.missing)
	require.Zero(t, runner.applyCalls)
	runner.denyDetach = false
	d.checkFirewallEvent(ctx, "netfilter_hook")
	require.False(t, d.planDetachPending, "firewall hook did not finish detaching or reinstalled without fresh topology")
	require.False(t, d.planOn)
	require.True(t, d.planPending)
	require.True(t, base.missing)
	require.Zero(t, runner.applyCalls)
	deletions := runner.deletions
	d.watch(ctx)
	require.Equal(t, deletions, runner.deletions, "watchdog mutated confirmed-detached rules without a topology snapshot")
	require.Zero(t, runner.applyCalls)
	unavailable = false
	d.watch(ctx)
	require.True(t, d.Status(ctx).Firewall, "watchdog did not restore interception after fresh topology became available")
	require.Equal(t, 1, runner.applyCalls)
}

func TestUnavailableTopologyDetachesResidualStartupJumps(t *testing.T) {
	holdMemoryLimit(t)
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, quietConfig(t)), runner)
	t.Cleanup(d.shutdown)
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{}, errors.New("route feed unavailable")
	}
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "startup with unreadable topology")
	require.NotNil(t, blocked, "startup with unreadable topology should park interception")
	require.True(t, runner.missing)
	require.Zero(t, runner.applyCalls)
	require.False(t, d.Status(t.Context()).Firewall)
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
	require.NoError(t, cfg.Validate())
	require.NoError(t, ValidateDNSRouterVPN(cfg, missing), "disabled fallback must not require topology")
	cfg.Connections[1].Disabled = false
	require.Error(t, ValidateDNSRouterVPN(cfg, missing), "enabled but unselected fallback must require topology")
	cfg.Connections[1].Disabled = true
	cfg.LAN.WAN = "wg-test"
	require.Error(t, cfg.Validate(), "disabled fallback must still reject WAN in static validation")
}

func TestSavedRouterDNSDistinguishesWrongDeviceFromMissingTunnel(t *testing.T) {
	holdMemoryLimit(t)
	links, err := net.Interfaces()
	require.NoError(t, err)
	var loopback string
	for _, link := range links {
		if link.Flags&net.FlagLoopback != 0 {
			loopback = link.Name
			break
		}
	}
	require.NotEmpty(t, loopback, "test requires a loopback interface")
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
			require.NoError(t, err)
			require.Equal(t, tc.block, blocked != nil)
			require.NotEqual(t, tc.block, d.Status(t.Context()).Firewall)
			if tc.block {
				err := d.RetrySavedTProxy(t.Context())
				require.ErrorContains(t, err, "not a verified outbound VPN", "recovery activated a known non-VPN interface")
				require.False(t, d.Status(t.Context()).Firewall)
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
	require.NoError(t, os.WriteFile(path, []byte(arp.String()), 0o600))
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
	d.readTopology = func(*model.Config) (topology.Topology, error) { return topology.Topology{}, nil }
	t.Cleanup(d.shutdown)

	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), func(ctx context.Context, cfg *model.Config) error {
		err := d.applyProtectedLocked(ctx, cfg, topology.Topology{}, ndmsRouting{}, true)
		assert.ErrorIs(t, err, compile.ErrIngressRuleBudget, "startup activation should return budget rejection")
		return err
	})
	d.mu.Unlock()
	require.NoError(t, err)
	require.NotNil(t, blocked, "oversized plan did not detach residual rules and leave management available")
	require.True(t, runner.missing)
	require.Zero(t, runner.applyCalls)
	require.False(t, d.Status(t.Context()).Firewall)
	require.Equal(t, "br0", d.Config().LAN.Interface)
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
	d.readTopology = func(*model.Config) (topology.Topology, error) { return topology.Topology{}, nil }
	d.plan.Interfaces = d.cfg.LAN.IngressInterfaces()
	d.route = tproxyRouteFor(d.cfg, d.plan.Interfaces)
	d.route.Mark = d.plan.FWMark
	accepted := d.plan.Render()

	d.watch(t.Context())
	require.True(t, d.neighborUpdatePending, "watchdog did not repair the last accepted firewall plan after rejecting the oversized neighbor snapshot")
	require.False(t, runner.missing)
	require.Equal(t, 1, runner.applyCalls)
	require.Equal(t, accepted, runner.restoreInput)

	// Apply with the same ingress must not accept the stale neighbor snapshot.
	draft := *d.cfg
	require.ErrorIs(t, d.Apply(t.Context(), &draft), compile.ErrIngressRuleBudget, "same-ingress Apply should return budget rejection")
	require.Equal(t, 1, runner.applyCalls, "rejected same-ingress Apply disturbed the last accepted firewall plan")
	require.Equal(t, accepted, d.plan.Render())
	require.True(t, d.neighborUpdatePending)
}

func TestIngressBudgetRejectsApplyWithoutReplacingAcceptedPlan(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	d.readTopology = func(*model.Config) (topology.Topology, error) { return topology.Topology{}, nil }
	d.opt.ARPPath = oversizedIngressARP(t)
	draft := quietConfig(t)
	draft.LAN.Interface = "br0"
	draft.LAN.AdditionalInterfaces = []string{"br1"}
	draft.DNS.Listen = "0.0.0.0:0"
	draft.Intercept.Mode = model.InterceptRedirect
	draft.Clients = []model.Client{{MAC: budgetClientMAC, Mode: model.ModeOff}}
	draft.Networks = []model.Network{{Name: "LAN", CIDR: "198.18.0.0/15", Mode: model.ModeSplit}}
	accepted, plan := d.cfg, d.plan.Render()

	require.ErrorIs(t, d.Apply(t.Context(), draft), compile.ErrIngressRuleBudget, "Apply should return budget rejection")
	require.Same(t, accepted, d.cfg, "rejected draft changed the accepted configuration or firewall plan")
	require.Equal(t, plan, d.plan.Render())
	require.True(t, d.planOn)
	require.Zero(t, runner.applyCalls)
}

type protectedInterceptionCallerKey struct{}

func TestCommitProtectedInterceptionRegression(t *testing.T) {
	// With no PATH entries and a bare fake name, the legacy compatibility
	// check cannot look at any files or locate a real executable.
	t.Setenv("PATH", "")
	const (
		redirect, tproxy = model.InterceptRedirect, model.InterceptTProxy
		legacy, nft      = model.FirewallBackendIPTables, model.FirewallBackendNFTables
	)
	rejected, cleanupRejected := errors.New("private commit failure"), errors.New("private cleanup failure")
	oldRoute := netfilter.TProxyRoute{Mark: 0x2000, Table: 101, Interfaces: []string{"br-lan"}}
	newRoute := netfilter.TProxyRoute{Mark: 0x2000, Table: 102, Interfaces: []string{"br-lan"}}
	for _, tt := range []struct {
		name                string
		oldBackend, backend string
		oldMode, mode       model.InterceptMode
		initialLease        bool
		ingress             []string // additional eligible interfaces
		staleIngress        bool     // the initial lease also covers br-guest
		reconcilable        bool     // the initial lease exposes its ownership
		table               int
		starting, blocked   bool
		canceled            bool
		scope, ownedScope   bool
		fakeIP, noIngress   bool
		fail, failCleanup   string
		reason, lastError   string
		cause, sentinel     error
		wantOps, wantState  string
		published           bool
		wantLease           netfilter.TProxyRoute
		leasePending        bool
	}{
		{name: "first legacy tproxy acquires before writing", backend: legacy, mode: tproxy, table: 102,
			wantOps: "acquire write", wantState: "owned ready", published: true, wantLease: newRoute},
		{name: "legacy refresh keeps its route", oldBackend: legacy, oldMode: tproxy, backend: legacy, mode: tproxy, initialLease: true,
			wantOps: "write", wantState: "owned ready", published: true, wantLease: oldRoute},
		{name: "legacy mode switch removes hooks before releasing route", oldBackend: legacy, oldMode: tproxy, backend: legacy, mode: redirect, initialLease: true,
			wantOps: "remove release write", wantState: "owned ready", published: true},
		{name: "prior removal failure retains rollback ownership", oldBackend: nft, oldMode: tproxy, backend: legacy, mode: redirect, initialLease: true,
			fail: "remove", cause: rejected, reason: "remove previous interception",
			wantOps: "remove", wantState: "owned detaching", wantLease: oldRoute},
		{name: "legacy to native checks residual jumps before lease and install", oldBackend: legacy, oldMode: redirect, backend: nft, mode: tproxy, table: 102,
			wantOps: "remove compat acquire check-route write verify", wantState: "owned ready", published: true, wantLease: newRoute},
		{name: "compatibility failure stops before releasing the old route", oldBackend: legacy, oldMode: tproxy, backend: nft, mode: redirect, initialLease: true,
			fail: "compat", cause: rejected, reason: "detach residual legacy interception rules",
			wantOps: "remove compat", wantLease: oldRoute},
		{name: "native startup already checked compatibility", backend: nft, mode: redirect, starting: true,
			wantOps: "write verify", wantState: "owned ready", published: true},
		{name: "native refresh keeps both table and lease", oldBackend: nft, oldMode: tproxy, backend: nft, mode: tproxy, initialLease: true,
			wantOps: "check-route write verify", wantState: "owned ready", published: true, wantLease: oldRoute},
		{name: "native routing table change detaches before replacing its lease", oldBackend: nft, oldMode: tproxy, backend: nft, mode: tproxy, initialLease: true, table: 102,
			wantOps: "remove release acquire check-route write verify", wantState: "owned ready", published: true, wantLease: newRoute},
		{name: "native exclusion of an ingress detaches before replacing its lease", oldBackend: nft, oldMode: tproxy, backend: nft, mode: tproxy, initialLease: true, staleIngress: true,
			wantOps: "remove release acquire check-route write verify", wantState: "owned ready", published: true, wantLease: oldRoute},
		{name: "legacy exclusion of an ingress replaces its lease", oldBackend: legacy, oldMode: tproxy, backend: legacy, mode: tproxy, initialLease: true, staleIngress: true,
			wantOps: "release acquire write", wantState: "owned ready", published: true, wantLease: oldRoute},
		{name: "legacy ingress change replaces its lease", oldBackend: legacy, oldMode: tproxy, backend: legacy, mode: tproxy, initialLease: true, ingress: []string{"br-work"},
			wantOps: "release acquire write", wantState: "owned ready", published: true,
			wantLease: netfilter.TProxyRoute{Mark: 0x2000, Table: 101, Interfaces: []string{"br-lan", "br-work"}}},
		{name: "native exclusion of an ingress reconciles without detaching", oldBackend: nft, oldMode: tproxy, backend: nft, mode: tproxy, initialLease: true, staleIngress: true, reconcilable: true,
			wantOps: "reconcile check-route write verify reconcile", wantState: "owned ready", published: true, wantLease: oldRoute},
		{name: "legacy exclusion of an ingress reconciles without releasing", oldBackend: legacy, oldMode: tproxy, backend: legacy, mode: tproxy, initialLease: true, staleIngress: true, reconcilable: true,
			wantOps: "reconcile write reconcile", wantState: "owned ready", published: true, wantLease: oldRoute},
		{name: "native additive ingress reconciles once before install", oldBackend: nft, oldMode: tproxy, backend: nft, mode: tproxy, initialLease: true, reconcilable: true, ingress: []string{"br-work"},
			wantOps: "reconcile check-route write verify", wantState: "owned ready", published: true,
			wantLease: netfilter.TProxyRoute{Mark: 0x2000, Table: 101, Interfaces: []string{"br-lan", "br-work"}}},
		{name: "legacy additive ingress reconciles once before install", oldBackend: legacy, oldMode: tproxy, backend: legacy, mode: tproxy, initialLease: true, reconcilable: true, ingress: []string{"br-work"},
			wantOps: "reconcile write", wantState: "owned ready", published: true,
			wantLease: netfilter.TProxyRoute{Mark: 0x2000, Table: 101, Interfaces: []string{"br-lan", "br-work"}}},
		{name: "native exclusion keeps union lease when firewall write fails", oldBackend: nft, oldMode: tproxy, backend: nft, mode: tproxy, initialLease: true, staleIngress: true, reconcilable: true,
			fail: "write", cause: rejected, sentinel: errInstallInterception, reason: "interception rules", lastError: "apply_failed",
			wantOps: "reconcile check-route write", wantState: "owned pending", published: true,
			wantLease: netfilter.TProxyRoute{Mark: 0x2000, Table: 101, Interfaces: []string{"br-lan", "br-guest"}}},
		{name: "native exclusion keeps union lease when firewall verify fails", oldBackend: nft, oldMode: tproxy, backend: nft, mode: tproxy, initialLease: true, staleIngress: true, reconcilable: true,
			fail: "verify", sentinel: errInstallInterception, reason: "interception rules", lastError: "verify_failed",
			wantOps: "reconcile check-route write verify", wantState: "owned pending", published: true,
			wantLease: netfilter.TProxyRoute{Mark: 0x2000, Table: 101, Interfaces: []string{"br-lan", "br-guest"}}},
		{name: "reconcilable lease is still replaced for another table", oldBackend: nft, oldMode: tproxy, backend: nft, mode: tproxy, initialLease: true, reconcilable: true, table: 102,
			wantOps: "remove release acquire check-route write verify", wantState: "owned ready", published: true, wantLease: newRoute},
		{name: "failed legacy rule retirement does not publish candidate", backend: legacy, mode: tproxy, noIngress: true,
			fail: "retire", cause: rejected, sentinel: errPolicyRouteAcquisition, reason: "acquire TPROXY policy route", wantOps: "retire"},
		{name: "legacy loss of all ingress releases its lease after firewall write", oldBackend: legacy, oldMode: tproxy, backend: legacy, mode: tproxy, initialLease: true, noIngress: true,
			wantOps: "write release retire", wantState: "owned ready", published: true},
		{name: "legacy loss of all ingress keeps lease when firewall write fails", oldBackend: legacy, oldMode: tproxy, backend: legacy, mode: tproxy, initialLease: true, noIngress: true,
			fail: "write", cause: rejected, sentinel: errInstallInterception, reason: "interception rules: iptables-restore failed", lastError: "apply_failed",
			wantOps: "write cleanup flush", wantState: "pending", published: true, wantLease: oldRoute},
		{name: "native loss of all ingress releases its lease after firewall verify", oldBackend: nft, oldMode: tproxy, backend: nft, mode: tproxy, initialLease: true, noIngress: true,
			wantOps: "write verify release retire", wantState: "owned ready", published: true},
		{name: "native loss of all ingress keeps lease when firewall write fails", oldBackend: nft, oldMode: tproxy, backend: nft, mode: tproxy, initialLease: true, noIngress: true,
			fail: "write", cause: rejected, sentinel: errInstallInterception, reason: "interception rules", lastError: "apply_failed",
			wantOps: "write", wantState: "owned pending", published: true, wantLease: oldRoute},
		{name: "legacy tproxy without ingress acquires nothing", backend: legacy, mode: tproxy, noIngress: true,
			wantOps: "retire retire write", wantState: "owned ready", published: true},
		{name: "native refresh without owned lease does not detach", oldBackend: nft, oldMode: tproxy, backend: nft, mode: tproxy, table: 102,
			wantOps: "acquire check-route write verify", wantState: "owned ready", published: true, wantLease: newRoute},
		{name: "failed early release preserves the lease for rollback", oldBackend: nft, oldMode: tproxy, backend: legacy, mode: redirect, initialLease: true,
			fail: "release", cause: rejected, reason: "release previous TPROXY policy route", lastError: "route_cleanup_failed",
			wantOps: "remove release", wantLease: oldRoute, leasePending: true},
		{name: "failed acquisition does not publish candidate", oldBackend: legacy, oldMode: redirect, backend: legacy, mode: tproxy, table: 102,
			fail: "acquire", cause: rejected, sentinel: errPolicyRouteAcquisition, reason: "acquire TPROXY policy route", wantOps: "remove acquire"},
		{name: "native downgrade releases only after verified replacement", oldBackend: nft, oldMode: tproxy, backend: nft, mode: redirect, initialLease: true,
			wantOps: "write verify release", wantState: "owned ready", published: true},
		{name: "native commit failure retains the old table and lease", oldBackend: nft, oldMode: tproxy, backend: nft, mode: redirect, initialLease: true,
			fail: "write", cause: rejected, sentinel: errInstallInterception, reason: "interception rules", lastError: "apply_failed",
			wantOps: "write", wantState: "owned pending", published: true, wantLease: oldRoute},
		{name: "native canceled before firewall commit keeps the old table and lease", oldBackend: nft, oldMode: tproxy, backend: nft, mode: redirect, initialLease: true,
			canceled: true, cause: context.Canceled, sentinel: errInstallInterception, reason: "interception rules: canceled", lastError: "apply_failed",
			wantState: "owned pending", published: true, wantLease: oldRoute},
		{name: "native verification failure must not release prior lease", oldBackend: nft, oldMode: tproxy, backend: nft, mode: redirect, initialLease: true,
			fail: "verify", sentinel: errInstallInterception, reason: "interception rules", lastError: "verify_failed",
			wantOps: "write verify", wantState: "owned pending", published: true, wantLease: oldRoute},
		{name: "failed late release leaves replacement installed", oldBackend: nft, oldMode: tproxy, backend: nft, mode: redirect, initialLease: true,
			fail: "release", cause: rejected, reason: "release previous TPROXY policy route", lastError: "route_cleanup_failed",
			wantOps: "write verify release", wantState: "owned ready", published: true, wantLease: oldRoute, leasePending: true},
		{name: "legacy failed write is cleaned with independent cancellation budget", oldBackend: nft, oldMode: redirect, backend: legacy, mode: redirect,
			fail: "cancel write", cause: context.Canceled, sentinel: errInstallInterception, reason: "interception rules: iptables-restore failed", lastError: "apply_failed",
			wantOps: "remove write cleanup flush", wantState: "pending", published: true},
		{name: "failed legacy cleanup is joined and remains owned", backend: legacy, mode: redirect,
			fail: "write", failCleanup: "cleanup", cause: rejected, sentinel: errInstallInterception, reason: "interception rules: iptables-restore failed", lastError: "apply_failed",
			wantOps: "write cleanup", wantState: "owned pending detaching", published: true},
		{name: "startup recovery owns failed legacy rules", backend: legacy, mode: redirect, blocked: true,
			fail: "write", cause: rejected, sentinel: errInstallInterception, reason: "interception rules: iptables-restore failed", lastError: "apply_failed",
			wantOps: "write", wantState: "owned pending", published: true},
		{name: "candidate scope suppresses unscoped cleanup", backend: legacy, mode: redirect, scope: true,
			fail: "write", cause: rejected, sentinel: errInstallInterception, reason: "interception rules: iptables-restore failed", lastError: "apply_failed",
			wantOps: "write", wantState: "owned pending", published: true},
		{name: "possible residual scope suppresses unscoped cleanup", backend: legacy, mode: redirect, ownedScope: true,
			fail: "write", cause: rejected, sentinel: errInstallInterception, reason: "interception rules: iptables-restore failed", lastError: "apply_failed",
			wantOps: "write", wantState: "owned pending", published: true},
		{name: "failed empty FakeIP plan detaches while keeping guard", oldBackend: legacy, oldMode: redirect, backend: legacy, mode: redirect, fakeIP: true, noIngress: true,
			fail: "cancel write", cause: context.Canceled, sentinel: errInstallInterception, reason: "interception rules: iptables-restore failed", lastError: "apply_failed",
			wantOps: "write guard cleanup", wantState: "pending fenced", published: true},
		{name: "failed empty FakeIP detach joins cleanup error", oldBackend: legacy, oldMode: redirect, backend: legacy, mode: redirect, fakeIP: true, noIngress: true,
			fail: "write", failCleanup: "cleanup", cause: rejected, sentinel: errInstallInterception, reason: "interception rules: iptables-restore failed", lastError: "apply_failed",
			wantOps: "write guard cleanup", wantState: "owned pending detaching fenced", published: true},
		{name: "address book failure requires dependency recovery instead of firewall cleanup", backend: legacy, mode: redirect, fakeIP: true,
			cause: engine.ErrFakeIPStore, reason: "provision FakeIP address book", lastError: "apply_failed",
			wantOps: "write verify", wantState: "owned pending dependencies", published: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.WithValue(t.Context(), protectedInterceptionCallerKey{}, true))
			defer cancel()
			if tt.canceled {
				cancel()
			}
			mark := oldRoute.Mark
			table := tt.table
			if table == 0 {
				table = oldRoute.Table
			}
			cfg := &model.Config{
				LAN:       model.LAN{Interface: "br-lan", AdditionalInterfaces: append([]string{"br-guest"}, tt.ingress...)}, // br-guest is excluded as WAN
				Intercept: model.Intercept{Mode: tt.mode, FWMark: mark, RouteTable: table},
			}
			prior := netfilter.Plan{Backend: tt.oldBackend, Mode: tt.oldMode, DNSPort: 5353}
			next := netfilter.Plan{Backend: tt.backend, Mode: tt.mode, FWMark: mark, UDPPort: 19081, TCPPort: 19080,
				DNSPort: 1053, Interfaces: append([]string{"br-lan"}, tt.ingress...), FakeIP: tt.fakeIP}
			if tt.noIngress {
				next.Interfaces = nil
			}
			if tt.scope {
				next.OpenWrtScope = &netfilter.OpenWrtScopePlan{Ingress: "scope-test"}
			}
			priorTopology := topology.Topology{PrimaryIfIndex: 2, ScopeIfIndex: 3}
			nextTopology := topology.Topology{PrimaryIfIndex: 20, ScopeIfIndex: 30}
			rollback := &model.Config{}
			rollbackIngress := []string{"previous-lan"}
			d := &Daemon{
				cfg: cfg,
				interceptionRuntime: interceptionRuntime{
					plan:              prior,
					topology:          priorTopology,
					scopeBoundIfIndex: 3,
					planOn:            tt.oldMode != "",
					ingressInstalled:  tt.oldMode != "",
					scopeMayExist:     tt.ownedScope,
				},
				apply: applyRuntime{
					rollbackPending:      rollback,
					rollbackIngress:      rollbackIngress,
					startingInterception: tt.starting,
				},
			}
			if tt.blocked {
				d.apply.startupBlocked = make(chan struct{})
			}
			if tt.fakeIP && !tt.noIngress {
				// Neither placeholder has bound sockets or an active core.
				d.dns, d.dnsBoundIfIndex = &dnsfront.Server{}, 20
			}
			var ops []string
			operation := func(op string) error {
				ops = append(ops, op)
				switch op {
				case tt.fail, tt.failCleanup:
					if op == tt.failCleanup {
						return cleanupRejected
					}
					return rejected
				case "write":
					if tt.fail == "cancel write" {
						cancel()
						return ctx.Err()
					}
				}
				return nil
			}
			held := netfilter.TProxyRoute{}
			release := func() error {
				if err := operation("release"); err != nil {
					return err
				}
				held = netfilter.TProxyRoute{}
				return nil
			}
			if tt.initialLease {
				held = oldRoute
				if tt.staleIngress {
					held.Interfaces = []string{"br-lan", "br-guest"}
				}
				d.route, d.routeRelease = held, release
				if tt.reconcilable {
					d.routeLease = &netfilter.TProxyRouteLease{}
				}
			}
			d.reconcileTProxyRoute = func(lease *netfilter.TProxyRouteLease, route netfilter.TProxyRoute) error {
				assert.Same(t, d.routeLease, lease)
				if err := operation("reconcile"); err != nil {
					return err
				}
				held = route
				return nil
			}
			d.retireLegacyTProxyRoute = func(route netfilter.TProxyRoute) error {
				assert.Equal(t, netfilter.TProxyRoute{Mark: mark, Table: table}, route, "retired route")
				return operation("retire")
			}
			d.acquireTProxyRoute = func(route netfilter.TProxyRoute) (func() error, error) {
				assert.Equal(t, netfilter.TProxyRoute{Mark: mark, Table: table, Interfaces: append([]string{"br-lan"}, tt.ingress...)}, route, "acquire route with existing lease %v", held)
				assert.Equal(t, netfilter.TProxyRoute{}, held, "acquire route %v with existing lease", route)
				if err := operation("acquire"); err != nil {
					return nil, err
				}
				held = route
				return release, nil
			}
			d.checkTProxyRoute = func(route netfilter.TProxyRoute) (bool, error) {
				if err := operation("check-route"); err != nil {
					return false, err
				}
				return held.Equal(route), nil
			}
			tableInstalled := tt.oldBackend == nft
			absentJump := &exec.ExitError{Stderr: []byte("Bad rule (does a matching rule exist in that chain?)")}
			published := func() bool { return d.plan.DNSPort == 1053 }
			write := func(callCtx context.Context) error {
				assert.True(t, published(), "firewall write reached the runner before candidate state took ownership")
				assert.Equal(t, 30, d.scopeBoundIfIndex, "firewall write reached the runner before candidate state took ownership")
				assert.Nil(t, d.apply.rollbackPending, "firewall write reached the runner before candidate state took ownership")
				assert.Nil(t, d.apply.rollbackIngress, "firewall write reached the runner before candidate state took ownership")
				assert.Equal(t, true, callCtx.Value(protectedInterceptionCallerKey{}), "firewall write lost caller context")
				return operation("write")
			}
			checkCleanupContext := func(cleanup context.Context) {
				t.Helper()
				_, ok := cleanup.Deadline()
				assert.True(t, ok, "cleanup did not get a fresh bounded context")
				assert.NoError(t, cleanup.Err(), "cleanup did not get a fresh bounded context")
				assert.Nil(t, cleanup.Value(protectedInterceptionCallerKey{}), "cleanup did not get a fresh bounded context")
			}
			var removing, flushing, verified bool
			runner := firewallPlanRunner{
				run: func(callCtx context.Context, input, name string, args ...string) error {
					switch {
					case name == "nft" && slices.Equal(args, []string{"-f", "-"}):
						if input == "delete table ip handle 42\n" {
							checkCleanupContext(callCtx)
							if err := operation("remove"); err != nil {
								return err
							}
							tableInstalled = false
							return nil
						}
						if !assert.Contains(t, input, "create table ip keenproxy ", "unexpected fake native batch") {
							return rejected
						}
						assert.Equal(t, tableInstalled, strings.HasPrefix(input, "delete table ip handle 42\n"), "atomic replacement delete with prior table present = %t", tableInstalled)
						if err := write(callCtx); err != nil {
							return err
						}
						tableInstalled = true
						return nil
					case name == "nft" && slices.Equal(args, []string{"-c", "-f", "-"}):
						return nil
					case name == "fake-restore" && slices.Contains(args, "--test"):
						return nil
					case name == "fake-restore":
						return write(callCtx)
					case name == "fake-iptables" && slices.Contains(args, "-C"):
						if tt.noIngress && slices.Contains(args, "REJECT") {
							return operation("guard")
						}
						if tt.fakeIP && !tt.noIngress && slices.Contains(args, "REJECT") && !verified {
							verified = true
							return operation("verify")
						}
						return nil
					case name == "fake-iptables" && slices.Contains(args, "-D"):
						checkCleanupContext(callCtx)
						if tt.fakeIP && tt.noIngress {
							assert.NotContains(t, args, netfilter.ChainQUIC, "FakeIP cleanup removed the pool guard jump")
						}
						if !removing {
							removing = true
							op := "remove"
							if published() {
								op = "cleanup"
							}
							if err := operation(op); err != nil {
								return err
							}
						}
						return absentJump
					case name == "fake-iptables" && slices.Contains(args, "-F"):
						if !flushing {
							flushing = true
							// Prior removal already has a distinct trace entry.
							if published() {
								return operation("flush")
							}
						}
						return nil
					case name == "fake-iptables" && slices.Contains(args, "-X"):
						return nil
					default:
						assert.Failf(t, "unexpected fake firewall call", "%s %v", name, args)
						return rejected
					}
				},
				capture: func(_ context.Context, name string, args ...string) ([]byte, error) {
					switch {
					case name == "nft" && slices.Equal(args, []string{"-j", "-a", "list", "tables"}):
						if !published() && tt.oldBackend != nft {
							if err := operation("compat"); err != nil {
								return nil, err
							}
						}
						tables := `{"table":{"family":"inet","name":"fw4","handle":1}}`
						if tableInstalled {
							tables += `,{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"keenproxy-managed-v1"}}`
						}
						return []byte(`{"nftables":[` + tables + `]}`), nil
					case name == "nft" && slices.Equal(args, []string{"-j", "-a", "-s", "list", "table", "ip", "keenproxy"}):
						if err := operation("verify"); err != nil {
							return nil, err
						}
						hooks := nftLifecycleInstalled
						base := `{"rule":{"family":"ip","table":"keenproxy","chain":"dns","handle":5,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-lan"}},{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":["tcp","udp"]}}},{"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":53}},{"redirect":{"port":1053}}]}}`
						switch {
						case len(next.Interfaces) == 0:
							hooks = strings.Replace(hooks, ",\n  "+base, "", 1)
						case len(next.Interfaces) > 1:
							var rules []string
							for i, iface := range next.Interfaces {
								r := strings.Replace(base, `"handle":5`, fmt.Sprintf(`"handle":%d`, 5+i), 1)
								r = strings.Replace(r, `"right":"br-lan"`, fmt.Sprintf(`"right":%q`, iface), 1)
								rules = append(rules, r)
							}
							hooks = strings.Replace(hooks, base, strings.Join(rules, ",\n  "), 1)
						}
						if tt.mode == tproxy {
							hooks = strings.TrimSuffix(hooks, "]}") + `,{"chain":{"family":"ip","table":"keenproxy","name":"udp_tproxy","type":"filter","hook":"prerouting","prio":-97,"policy":"accept","handle":11}}]}`
						}
						return []byte(hooks), nil
					default:
						assert.Failf(t, "unexpected fake firewall query", "%s %v", name, args)
						return nil, rejected
					}
				},
			}
			d.opt.Firewall = &netfilter.Firewall{Run: runner, IPTables: "fake-iptables", Restore: "fake-restore"}

			// Snapshot mutable fixture values, but keep the rollback config's pointer identity.
			wantPlan, wantTopology, wantRollback, wantIngress := prior, priorTopology, rollback, slices.Clone(rollbackIngress)
			if tt.published {
				wantPlan, wantTopology, wantRollback, wantIngress = next, nextTopology, nil, nil
				wantPlan.Interfaces = slices.Clone(next.Interfaces)
				if tt.scope {
					wantPlan.OpenWrtScope = &netfilter.OpenWrtScopePlan{Ingress: "scope-test"}
				}
			}
			var logs bytes.Buffer
			timing := startupTiming{log: slog.New(slog.NewJSONHandler(&logs, nil))}
			d.mu.Lock()
			err := d.commitProtectedInterceptionLocked(ctx, cfg, nextTopology, next, timing)
			d.mu.Unlock()

			if tt.reason != "" {
				assert.Error(t, err, "want reason %q", tt.reason)
			} else {
				assert.NoError(t, err)
			}
			if tt.cause != nil {
				assert.ErrorIs(t, err, tt.cause)
			}
			if errors.Is(tt.sentinel, errInstallInterception) {
				assert.ErrorIs(t, err, errInstallInterception)
			} else {
				assert.NotErrorIs(t, err, errInstallInterception)
			}
			if errors.Is(tt.sentinel, errPolicyRouteAcquisition) {
				assert.ErrorIs(t, err, errPolicyRouteAcquisition)
			} else {
				assert.NotErrorIs(t, err, errPolicyRouteAcquisition)
			}
			if tt.failCleanup != "" {
				assert.ErrorIs(t, err, cleanupRejected)
			} else {
				assert.NotErrorIs(t, err, cleanupRejected)
			}
			if err != nil {
				got, want := configFailureReason(err), tt.reason
				if errors.Is(tt.cause, engine.ErrFakeIPStore) {
					// Both the explicit stage and the safe public reason survive.
					assert.Equal(t, want, configFailureStage(err), "failure stage")
					want = "FakeIP address book unavailable"
				}
				assert.Equal(t, want, got, "safe failure reason")
			}
			assert.Equal(t, tt.wantOps, strings.Join(ops, " "), "operations")
			assert.Equal(t, tt.wantLease, held, "route ownership kernel")
			if !tt.wantLease.Equal(netfilter.TProxyRoute{}) {
				assert.NotNil(t, d.routeRelease, "route ownership held")
				assert.Equal(t, tt.wantLease, d.route, "route ownership daemon")
			} else {
				assert.Nil(t, d.routeRelease, "route ownership held")
			}
			assert.Equal(t, tt.leasePending, d.routeReleasePending, "route ownership pending")
			assert.Equal(t, wantPlan, d.plan, "plan ownership did not match publication=%t", tt.published)
			assert.Equal(t, wantTopology, d.topology, "topology ownership did not match publication=%t", tt.published)
			assert.Equal(t, wantTopology.ScopeIfIndex, d.scopeBoundIfIndex, "scope ownership did not match publication=%t", tt.published)
			if wantRollback == nil {
				assert.Nil(t, d.apply.rollbackPending, "rollback ownership did not match publication=%t", tt.published)
			} else {
				assert.Same(t, wantRollback, d.apply.rollbackPending, "rollback ownership did not match publication=%t", tt.published)
			}
			assert.Equal(t, wantIngress, d.apply.rollbackIngress, "rollback ingress ownership did not match publication=%t", tt.published)
			var state []string
			for _, flag := range []struct {
				name string
				on   bool
			}{
				{"owned", d.planOn}, {"ready", d.ingressInstalled}, {"pending", d.planPending},
				{"detaching", d.planDetachPending}, {"fenced", d.dnsResumeAfterFirewall}, {"dependencies", d.dependenciesPending},
			} {
				if flag.on {
					state = append(state, flag.name)
				}
			}
			assert.Equal(t, tt.wantState, strings.Join(state, " "), "firewall state")
			assert.Equal(t, tt.lastError, d.firewallRun.lastError, "firewall diagnostic")
			var wantPhases []string
			firewallAdded := false
			for _, op := range strings.Fields(tt.wantOps) {
				switch op {
				case "acquire", "reconcile":
					wantPhases = append(wantPhases, "TPROXY policy route", "TPROXY policy route")
				case "write":
					if tt.published && !firewallAdded {
						wantPhases = append(wantPhases, "firewall", "firewall")
						firewallAdded = true
					}
				}
			}
			if tt.published && !firewallAdded {
				wantPhases = append(wantPhases, "firewall", "firewall")
			}
			assertProtectedInterceptionTiming(t, logs.Bytes(), wantPhases, tt.fail == "acquire", !strings.Contains(tt.wantState, "ready"))
		})
	}
}

func TestCommitProtectedInterceptionTwoPhaseReconcile(t *testing.T) {
	const (
		nft    = model.FirewallBackendNFTables
		legacy = model.FirewallBackendIPTables
		tproxy = model.InterceptTProxy
		mark   = uint32(0x2000)
		table  = 101
	)
	rejected := errors.New("synthetic firewall write failure")

	cases := []struct {
		name           string
		backend        string
		initialIngress []string
		nextIngress    []string
		failWrite      bool
		wantSteps      []string
		wantReconciles [][]string
		wantFinalLease []string
	}{
		{
			name:           "native shrink reconciles union before firewall and prunes after",
			backend:        nft,
			initialIngress: []string{"br0", "br1"},
			nextIngress:    []string{"br0"},
			wantSteps:      []string{"reconcile", "write", "reconcile"},
			wantReconciles: [][]string{{"br0", "br1"}, {"br0"}},
			wantFinalLease: []string{"br0"},
		},
		{
			name:           "legacy shrink reconciles union before firewall and prunes after",
			backend:        legacy,
			initialIngress: []string{"br0", "br1"},
			nextIngress:    []string{"br0"},
			wantSteps:      []string{"reconcile", "write", "reconcile"},
			wantReconciles: [][]string{{"br0", "br1"}, {"br0"}},
			wantFinalLease: []string{"br0"},
		},
		{
			name:           "native shrink and add reconciles union first then prunes dropped interface",
			backend:        nft,
			initialIngress: []string{"br0", "br1"},
			nextIngress:    []string{"br0", "br2"},
			wantSteps:      []string{"reconcile", "write", "reconcile"},
			wantReconciles: [][]string{{"br0", "br2", "br1"}, {"br0", "br2"}},
			wantFinalLease: []string{"br0", "br2"},
		},
		{
			name:           "native failed firewall install during shrink does not prune br1",
			backend:        nft,
			initialIngress: []string{"br0", "br1"},
			nextIngress:    []string{"br0"},
			failWrite:      true,
			wantSteps:      []string{"reconcile", "write"},
			wantReconciles: [][]string{{"br0", "br1"}},
			wantFinalLease: []string{"br0", "br1"},
		},
		{
			name:           "legacy failed firewall install during shrink does not prune br1",
			backend:        legacy,
			initialIngress: []string{"br0", "br1"},
			nextIngress:    []string{"br0"},
			failWrite:      true,
			wantSteps:      []string{"reconcile", "write"},
			wantReconciles: [][]string{{"br0", "br1"}},
			wantFinalLease: []string{"br0", "br1"},
		},
		{
			name:           "purely additive ingress performs single reconcile before install",
			backend:        nft,
			initialIngress: []string{"br0"},
			nextIngress:    []string{"br0", "br1"},
			wantSteps:      []string{"reconcile", "write"},
			wantReconciles: [][]string{{"br0", "br1"}},
			wantFinalLease: []string{"br0", "br1"},
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &model.Config{
				LAN:       model.LAN{Interface: tt.nextIngress[0], AdditionalInterfaces: tt.nextIngress[1:]},
				Intercept: model.Intercept{Mode: tproxy, FWMark: mark, RouteTable: table},
			}
			prior := netfilter.Plan{Backend: tt.backend, Mode: tproxy, FWMark: mark, Interfaces: tt.initialIngress, DNSPort: 5353}
			next := netfilter.Plan{Backend: tt.backend, Mode: tproxy, FWMark: mark, UDPPort: 19081, TCPPort: 19080, DNSPort: 1053, Interfaces: tt.nextIngress}

			held := netfilter.TProxyRoute{Mark: mark, Table: table, Interfaces: append([]string(nil), tt.initialIngress...)}
			d := &Daemon{
				cfg: cfg,
				interceptionRuntime: interceptionRuntime{
					plan:             prior,
					planOn:           true,
					ingressInstalled: true,
					route:            held,
					routeLease:       &netfilter.TProxyRouteLease{},
					routeRelease:     func() error { t.Fatal("unexpected route release"); return nil },
				},
			}

			var steps []string
			var reconciles [][]string
			d.reconcileTProxyRoute = func(lease *netfilter.TProxyRouteLease, route netfilter.TProxyRoute) error {
				assert.Same(t, d.routeLease, lease)
				steps = append(steps, "reconcile")
				reconciles = append(reconciles, append([]string(nil), route.Interfaces...))
				held = route
				return nil
			}
			d.checkTProxyRoute = func(route netfilter.TProxyRoute) (bool, error) {
				return held.Equal(route), nil
			}

			runner := firewallPlanRunner{
				run: func(_ context.Context, input, name string, args ...string) error {
					switch {
					case name == "nft" && slices.Equal(args, []string{"-c", "-f", "-"}):
						return nil
					case name == "nft" && slices.Equal(args, []string{"-f", "-"}):
						steps = append(steps, "write")
						// Before firewall replacement completes, dropped interfaces must still be routed.
						for _, iface := range tt.initialIngress {
							assert.Contains(t, held.Interfaces, iface, "dropped interface %q pruned before firewall install", iface)
						}
						if tt.failWrite {
							return rejected
						}
						return nil
					case name == "fake-restore":
						steps = append(steps, "write")
						for _, iface := range tt.initialIngress {
							assert.Contains(t, held.Interfaces, iface, "dropped interface %q pruned before firewall install", iface)
						}
						if tt.failWrite {
							return rejected
						}
						return nil
					case name == "fake-iptables":
						if slices.Contains(args, "-D") {
							return &exec.ExitError{Stderr: []byte("Bad rule (does a matching rule exist in that chain?)")}
						}
						return nil
					default:
						return fmt.Errorf("unexpected command %s %v", name, args)
					}
				},
				capture: func(_ context.Context, name string, args ...string) ([]byte, error) {
					switch {
					case name == "nft" && slices.Equal(args, []string{"-j", "-a", "list", "tables"}):
						return []byte(`{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}},{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"keenproxy-managed-v1"}}]}`), nil
					case name == "nft" && slices.Equal(args, []string{"-j", "-a", "-s", "list", "table", "ip", "keenproxy"}):
						hooks := nftLifecycleInstalled
						base := `{"rule":{"family":"ip","table":"keenproxy","chain":"dns","handle":5,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-lan"}},{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":["tcp","udp"]}}},{"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":53}},{"redirect":{"port":1053}}]}}`
						var rules []string
						for i, iface := range next.Interfaces {
							r := strings.Replace(base, `"handle":5`, fmt.Sprintf(`"handle":%d`, 5+i), 1)
							r = strings.Replace(r, `"right":"br-lan"`, fmt.Sprintf(`"right":%q`, iface), 1)
							rules = append(rules, r)
						}
						hooks = strings.Replace(hooks, base, strings.Join(rules, ",\n  "), 1)
						hooks = strings.TrimSuffix(hooks, "]}") + `,{"chain":{"family":"ip","table":"keenproxy","name":"udp_tproxy","type":"filter","hook":"prerouting","prio":-97,"policy":"accept","handle":11}}]}`
						return []byte(hooks), nil
					default:
						return nil, fmt.Errorf("unexpected output %s %v", name, args)
					}
				},
			}
			d.opt.Firewall = &netfilter.Firewall{Run: runner, IPTables: "fake-iptables", Restore: "fake-restore"}

			d.mu.Lock()
			err := d.commitProtectedInterceptionLocked(t.Context(), cfg, topology.Topology{}, next, startupTiming{})
			d.mu.Unlock()

			if tt.failWrite {
				require.ErrorIs(t, err, rejected)
				require.ErrorIs(t, err, errInstallInterception)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantSteps, steps, "reconcile/write ordering")
			assert.Equal(t, tt.wantReconciles, reconciles, "reconcile targets")
			assert.True(t, held.Equal(netfilter.TProxyRoute{Mark: mark, Table: table, Interfaces: tt.wantFinalLease}),
				"final kernel lease %v != want %v", held.Interfaces, tt.wantFinalLease)
			assert.True(t, d.route.Equal(netfilter.TProxyRoute{Mark: mark, Table: table, Interfaces: tt.wantFinalLease}),
				"final daemon lease %v != want %v", d.route.Interfaces, tt.wantFinalLease)
		})
	}
}

func TestCommitProtectedInterceptionRollbackAfterPruneFailureKeepsUnion(t *testing.T) {
	const (
		nft    = model.FirewallBackendNFTables
		tproxy = model.InterceptTProxy
		mark   = uint32(0x2000)
		table  = 101
	)
	pruneErr := errors.New("synthetic phase-2 prune failure")

	cfgOld := &model.Config{
		LAN:       model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1"}},
		Intercept: model.Intercept{Mode: tproxy, FWMark: mark, RouteTable: table},
	}
	cfgNew := &model.Config{
		LAN:       model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br2"}},
		Intercept: model.Intercept{Mode: tproxy, FWMark: mark, RouteTable: table},
	}
	planOld := netfilter.Plan{Backend: nft, Mode: tproxy, FWMark: mark, UDPPort: 19081, TCPPort: 19080, DNSPort: 1053, Interfaces: []string{"br0", "br1"}}
	planNew := netfilter.Plan{Backend: nft, Mode: tproxy, FWMark: mark, UDPPort: 19081, TCPPort: 19080, DNSPort: 1053, Interfaces: []string{"br0", "br2"}}

	held := netfilter.TProxyRoute{Mark: mark, Table: table, Interfaces: []string{"br0", "br1"}}
	d := &Daemon{
		cfg: cfgOld,
		interceptionRuntime: interceptionRuntime{
			plan:             planOld,
			planOn:           true,
			ingressInstalled: true,
			route:            held,
			routeLease:       &netfilter.TProxyRouteLease{},
			routeRelease:     func() error { t.Fatal("unexpected route release"); return nil },
		},
	}

	activePlan := planNew
	var steps []string
	var reconciles [][]string
	failSecondReconcile := true
	reconcileCalls := 0
	d.reconcileTProxyRoute = func(lease *netfilter.TProxyRouteLease, route netfilter.TProxyRoute) error {
		reconcileCalls++
		steps = append(steps, "reconcile")
		reconciles = append(reconciles, append([]string(nil), route.Interfaces...))
		if failSecondReconcile && reconcileCalls == 2 {
			return pruneErr
		}
		held = route
		return nil
	}
	d.checkTProxyRoute = func(route netfilter.TProxyRoute) (bool, error) {
		return held.Equal(route), nil
	}

	runner := firewallPlanRunner{
		run: func(_ context.Context, input, name string, args ...string) error {
			switch {
			case name == "nft" && slices.Equal(args, []string{"-c", "-f", "-"}):
				return nil
			case name == "nft" && slices.Equal(args, []string{"-f", "-"}):
				steps = append(steps, "write")
				// During rollback, br2 (from the installed planNew) must still be routed!
				if slices.Equal(activePlan.Interfaces, planOld.Interfaces) {
					assert.Contains(t, held.Interfaces, "br2", "rollback dropped active br2 before restoring old firewall")
				}
				return nil
			default:
				return fmt.Errorf("unexpected command %s %v", name, args)
			}
		},
		capture: func(_ context.Context, name string, args ...string) ([]byte, error) {
			switch {
			case name == "nft" && slices.Equal(args, []string{"-j", "-a", "list", "tables"}):
				return []byte(`{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}},{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"keenproxy-managed-v1"}}]}`), nil
			case name == "nft" && slices.Equal(args, []string{"-j", "-a", "-s", "list", "table", "ip", "keenproxy"}):
				hooks := nftLifecycleInstalled
				base := `{"rule":{"family":"ip","table":"keenproxy","chain":"dns","handle":5,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-lan"}},{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":["tcp","udp"]}}},{"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":53}},{"redirect":{"port":1053}}]}}`
				var rules []string
				for i, iface := range activePlan.Interfaces {
					r := strings.Replace(base, `"handle":5`, fmt.Sprintf(`"handle":%d`, 5+i), 1)
					r = strings.Replace(r, `"right":"br-lan"`, fmt.Sprintf(`"right":%q`, iface), 1)
					rules = append(rules, r)
				}
				hooks = strings.Replace(hooks, base, strings.Join(rules, ",\n  "), 1)
				hooks = strings.TrimSuffix(hooks, "]}") + `,{"chain":{"family":"ip","table":"keenproxy","name":"udp_tproxy","type":"filter","hook":"prerouting","prio":-97,"policy":"accept","handle":11}}]}`
				return []byte(hooks), nil
			default:
				return nil, fmt.Errorf("unexpected output %s %v", name, args)
			}
		},
	}
	d.opt.Firewall = &netfilter.Firewall{Run: runner, IPTables: "fake-iptables", Restore: "fake-restore"}

	// Step 1: Apply {br0, br2}; phase-2 prune fails and clears d.route.Interfaces.
	d.mu.Lock()
	err := d.commitProtectedInterceptionLocked(t.Context(), cfgNew, topology.Topology{}, planNew, startupTiming{})
	d.mu.Unlock()
	require.ErrorIs(t, err, pruneErr)
	require.Nil(t, d.route.Interfaces, "failed reconcile clears d.route.Interfaces")
	require.Equal(t, []string{"br0", "br2"}, d.plan.Interfaces, "new firewall plan is active")

	// Step 2: Rollback to {br0, br1}; must still compute union {br0, br1, br2}
	// from the active firewall plan before restoring {br0, br1}, then prune br2.
	activePlan = planOld
	steps = nil
	reconciles = nil
	d.mu.Lock()
	err = d.commitProtectedInterceptionLocked(t.Context(), cfgOld, topology.Topology{}, planOld, startupTiming{})
	d.mu.Unlock()
	require.NoError(t, err)
	assert.Equal(t, []string{"reconcile", "write", "reconcile"}, steps)
	assert.Equal(t, [][]string{{"br0", "br1", "br2"}, {"br0", "br1"}}, reconciles)
	assert.True(t, d.route.Equal(netfilter.TProxyRoute{Mark: mark, Table: table, Interfaces: []string{"br0", "br1"}}))
}

func TestInstallTopologyPlanTwoPhaseTProxyRoute(t *testing.T) {
	const (
		nft    = model.FirewallBackendNFTables
		legacy = model.FirewallBackendIPTables
		tproxy = model.InterceptTProxy
		mark   = uint32(0x2000)
		table  = 101
	)
	rejected := errors.New("synthetic firewall write failure")

	cases := []struct {
		name           string
		backend        string
		initialIngress []string
		nextIngress    []string
		failWrite      bool
		wantSteps      []string
		wantFinalLease []string
		wantReleased   bool
	}{
		{
			name:           "native topology shrink keeps union until after verify then prunes",
			backend:        nft,
			initialIngress: []string{"br0", "br1"},
			nextIngress:    []string{"br0"},
			wantSteps:      []string{"write", "reconcile"},
			wantFinalLease: []string{"br0"},
		},
		{
			name:           "legacy topology shrink keeps union until after write then prunes",
			backend:        legacy,
			initialIngress: []string{"br0", "br1"},
			nextIngress:    []string{"br0"},
			wantSteps:      []string{"write", "reconcile"},
			wantFinalLease: []string{"br0"},
		},
		{
			name:           "native topology shrink write failure does not prune",
			backend:        nft,
			initialIngress: []string{"br0", "br1"},
			nextIngress:    []string{"br0"},
			failWrite:      true,
			wantSteps:      []string{"write"},
			wantFinalLease: []string{"br0", "br1"},
		},
		{
			name:           "native topology empty ingress releases only after firewall verify",
			backend:        nft,
			initialIngress: []string{"br0"},
			nextIngress:    nil,
			wantSteps:      []string{"write", "release", "retire"},
			wantReleased:   true,
		},
		{
			name:           "legacy topology empty ingress releases only after firewall write",
			backend:        legacy,
			initialIngress: []string{"br0"},
			nextIngress:    nil,
			wantSteps:      []string{"write", "release", "retire"},
			wantReleased:   true,
		},
		{
			name:           "legacy topology empty ingress write failure keeps lease",
			backend:        legacy,
			initialIngress: []string{"br0"},
			nextIngress:    nil,
			failWrite:      true,
			wantSteps:      []string{"write"},
			wantFinalLease: []string{"br0"},
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &model.Config{
				LAN:       model.LAN{Interface: "br0"},
				Intercept: model.Intercept{Mode: tproxy, FWMark: mark, RouteTable: table},
			}
			prior := netfilter.Plan{Backend: tt.backend, Mode: tproxy, FWMark: mark, UDPPort: 19081, TCPPort: 19080, DNSPort: 1053, Interfaces: tt.initialIngress}
			next := netfilter.Plan{Backend: tt.backend, Mode: tproxy, FWMark: mark, UDPPort: 19081, TCPPort: 19080, DNSPort: 1053, Interfaces: tt.nextIngress}

			held := netfilter.TProxyRoute{Mark: mark, Table: table, Interfaces: append([]string(nil), tt.initialIngress...)}
			released := false
			var steps []string
			d := &Daemon{
				cfg: cfg,
				log: slog.New(slog.DiscardHandler),
				interceptionRuntime: interceptionRuntime{
					plan:             prior,
					planOn:           true,
					ingressInstalled: true,
					route:            held,
					routeLease:       &netfilter.TProxyRouteLease{},
					routeRelease: func() error {
						steps = append(steps, "release")
						released = true
						held = netfilter.TProxyRoute{}
						return nil
					},
				},
			}
			d.reconcileTProxyRoute = func(lease *netfilter.TProxyRouteLease, route netfilter.TProxyRoute) error {
				steps = append(steps, "reconcile")
				held = route
				return nil
			}
			d.checkTProxyRoute = func(route netfilter.TProxyRoute) (bool, error) {
				return held.Equal(route), nil
			}
			d.retireLegacyTProxyRoute = func(route netfilter.TProxyRoute) error {
				steps = append(steps, "retire")
				return nil
			}

			runner := firewallPlanRunner{
				run: func(_ context.Context, input, name string, args ...string) error {
					switch {
					case name == "nft" && slices.Equal(args, []string{"-c", "-f", "-"}):
						return nil
					case name == "nft" && slices.Equal(args, []string{"-f", "-"}):
						if !strings.Contains(input, "table ip keenproxy {") {
							return nil
						}
						steps = append(steps, "write")
						assert.False(t, released, "route lease released before firewall write")
						for _, iface := range tt.initialIngress {
							assert.Contains(t, held.Interfaces, iface, "dropped interface %q pruned before firewall write", iface)
						}
						if tt.failWrite {
							return rejected
						}
						return nil
					case name == "fake-restore":
						steps = append(steps, "write")
						assert.False(t, released, "route lease released before firewall write")
						for _, iface := range tt.initialIngress {
							assert.Contains(t, held.Interfaces, iface, "dropped interface %q pruned before firewall write", iface)
						}
						if tt.failWrite {
							return rejected
						}
						return nil
					case name == "fake-iptables":
						if slices.Contains(args, "-D") {
							return &exec.ExitError{Stderr: []byte("Bad rule (does a matching rule exist in that chain?)")}
						}
						return nil
					default:
						return fmt.Errorf("unexpected command %s %v", name, args)
					}
				},
				capture: func(_ context.Context, name string, args ...string) ([]byte, error) {
					switch {
					case name == "nft" && slices.Equal(args, []string{"-j", "-a", "list", "tables"}):
						return []byte(`{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}},{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"keenproxy-managed-v1"}}]}`), nil
					case name == "nft" && slices.Equal(args, []string{"-j", "-a", "-s", "list", "table", "ip", "keenproxy"}):
						hooks := nftLifecycleInstalled
						base := `{"rule":{"family":"ip","table":"keenproxy","chain":"dns","handle":5,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-lan"}},{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":["tcp","udp"]}}},{"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":53}},{"redirect":{"port":1053}}]}}`
						if len(next.Interfaces) == 0 {
							hooks = strings.Replace(hooks, ",\n  "+base, "", 1)
						} else {
							var rules []string
							for i, iface := range next.Interfaces {
								r := strings.Replace(base, `"handle":5`, fmt.Sprintf(`"handle":%d`, 5+i), 1)
								r = strings.Replace(r, `"right":"br-lan"`, fmt.Sprintf(`"right":%q`, iface), 1)
								rules = append(rules, r)
							}
							hooks = strings.Replace(hooks, base, strings.Join(rules, ",\n  "), 1)
						}
						hooks = strings.TrimSuffix(hooks, "]}") + `,{"chain":{"family":"ip","table":"keenproxy","name":"udp_tproxy","type":"filter","hook":"prerouting","prio":-97,"policy":"accept","handle":11}}]}`
						return []byte(hooks), nil
					default:
						return nil, fmt.Errorf("unexpected output %s %v", name, args)
					}
				},
			}
			d.opt.Firewall = &netfilter.Firewall{Run: runner, IPTables: "fake-iptables", Restore: "fake-restore"}

			d.mu.Lock()
			ok := d.installTopologyPlanLocked(t.Context(), topology.Topology{}, next, compile.ScopeGuardNone, devices.Neighbors{}, false)
			d.mu.Unlock()

			assert.Equal(t, !tt.failWrite, ok)
			assert.Equal(t, tt.wantSteps, steps)
			assert.Equal(t, tt.wantReleased, released)
			if !tt.wantReleased {
				assert.True(t, held.Equal(netfilter.TProxyRoute{Mark: mark, Table: table, Interfaces: tt.wantFinalLease}),
					"final kernel lease %v != want %v", held.Interfaces, tt.wantFinalLease)
			}
		})
	}
}

func TestInstallTopologyPlanPostCommitRouteCleanupFailureKeepsFirewall(t *testing.T) {
	const (
		nft    = model.FirewallBackendNFTables
		tproxy = model.InterceptTProxy
		mark   = uint32(0x2000)
		table  = 101
	)
	cleanupErr := errors.New("transient netlink EBUSY")

	cases := []struct {
		name           string
		initialIngress []string
		nextIngress    []string
		failPrune      bool
		failRelease    bool
	}{
		{
			name:           "prune failure keeps verified firewall and recovers on watchdog retry",
			initialIngress: []string{"br0", "br1"},
			nextIngress:    []string{"br0"},
			failPrune:      true,
		},
		{
			name:           "empty ingress release failure keeps verified firewall and recovers on watchdog retry",
			initialIngress: []string{"br0", "br1"},
			nextIngress:    nil,
			failRelease:    true,
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &model.Config{
				LAN:       model.LAN{Interface: "br0"},
				Intercept: model.Intercept{Mode: tproxy, FWMark: mark, RouteTable: table},
			}
			prior := netfilter.Plan{Backend: nft, Mode: tproxy, FWMark: mark, UDPPort: 19081, TCPPort: 19080, DNSPort: 1053, Interfaces: tt.initialIngress}
			next := netfilter.Plan{Backend: nft, Mode: tproxy, FWMark: mark, UDPPort: 19081, TCPPort: 19080, DNSPort: 1053, Interfaces: tt.nextIngress}
			priorTopo := topology.Topology{Ingress: topology.IngressSelection{Interfaces: tt.initialIngress}}
			nextTopo := topology.Topology{Ingress: topology.IngressSelection{Interfaces: tt.nextIngress}}

			held := netfilter.TProxyRoute{Mark: mark, Table: table, Interfaces: append([]string(nil), tt.initialIngress...)}
			failPrune := tt.failPrune
			failRelease := tt.failRelease
			released := false
			detached := false

			d := New(Options{Log: slog.New(slog.DiscardHandler)})
			d.cfg = cfg
			d.plan = prior
			d.topology = priorTopo
			d.planOn = true
			d.ingressInstalled = true
			d.route = held
			d.routeLease = &netfilter.TProxyRouteLease{}
			d.routeRelease = func() error {
				if failRelease {
					return cleanupErr
				}
				released = true
				held = netfilter.TProxyRoute{}
				return nil
			}
			d.reconcileTProxyRoute = func(_ *netfilter.TProxyRouteLease, route netfilter.TProxyRoute) error {
				if failPrune && slices.Equal(route.Interfaces, tt.nextIngress) {
					return cleanupErr
				}
				held = route
				return nil
			}
			d.checkTProxyRoute = func(route netfilter.TProxyRoute) (bool, error) {
				return held.Equal(route), nil
			}
			d.retireLegacyTProxyRoute = func(netfilter.TProxyRoute) error { return nil }

			runner := firewallPlanRunner{
				run: func(_ context.Context, input, name string, args ...string) error {
					if name == "nft" && slices.Equal(args, []string{"-f", "-"}) && !strings.Contains(input, "table ip keenproxy {") {
						detached = true
					}
					return nil
				},
				capture: func(_ context.Context, name string, args ...string) ([]byte, error) {
					switch {
					case name == "nft" && slices.Equal(args, []string{"-j", "-a", "list", "tables"}):
						return []byte(`{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}},{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"keenproxy-managed-v1"}}]}`), nil
					case name == "nft" && slices.Equal(args, []string{"-j", "-a", "-s", "list", "table", "ip", "keenproxy"}):
						hooks := nftLifecycleInstalled
						base := `{"rule":{"family":"ip","table":"keenproxy","chain":"dns","handle":5,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-lan"}},{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":["tcp","udp"]}}},{"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":53}},{"redirect":{"port":1053}}]}}`
						if len(next.Interfaces) == 0 {
							hooks = strings.Replace(hooks, ",\n  "+base, "", 1)
						} else {
							var rules []string
							for i, iface := range next.Interfaces {
								r := strings.Replace(base, `"handle":5`, fmt.Sprintf(`"handle":%d`, 5+i), 1)
								r = strings.Replace(r, `"right":"br-lan"`, fmt.Sprintf(`"right":%q`, iface), 1)
								rules = append(rules, r)
							}
							hooks = strings.Replace(hooks, base, strings.Join(rules, ",\n  "), 1)
						}
						hooks = strings.TrimSuffix(hooks, "]}") + `,{"chain":{"family":"ip","table":"keenproxy","name":"udp_tproxy","type":"filter","hook":"prerouting","prio":-97,"policy":"accept","handle":11}}]}`
						return []byte(hooks), nil
					default:
						return nil, fmt.Errorf("unexpected output %s %v", name, args)
					}
				},
			}
			d.opt.Firewall = &netfilter.Firewall{Run: runner}

			d.mu.Lock()
			ok := d.installTopologyPlanLocked(t.Context(), nextTopo, next, compile.ScopeGuardNone, devices.Neighbors{}, true)
			gotPlan := d.plan
			gotTopo := d.topology
			gotInstalled := d.ingressInstalled
			gotDepPending := d.dependenciesPending
			gotLastErr := d.firewallRun.lastError
			gotCleanupHealthy := d.tproxyRouteCleanupHealthyLocked()
			d.mu.Unlock()

			require.True(t, ok, "post-commit cleanup failure must not fail topology install")
			assert.False(t, detached, "verified firewall must not be detached on post-commit route cleanup failure")
			assert.Equal(t, next.Interfaces, gotPlan.Interfaces, "new plan must be kept")
			assert.Equal(t, nextTopo.Ingress.Interfaces, gotTopo.Ingress.Interfaces, "new topology must be kept")
			assert.True(t, gotInstalled, "verified firewall must stay installed")
			assert.False(t, gotDepPending, "dependenciesPending must stay false when firewall succeeded")
			assert.Equal(t, "route_cleanup_failed", gotLastErr)
			assert.False(t, gotCleanupHealthy, "watchdog must see unhealthy route cleanup so it retries")

			// Watchdog retry after transient netlink error clears.
			failPrune = false
			failRelease = false
			d.mu.Lock()
			d.checkFirewall(t.Context(), "watchdog")
			gotCleanupHealthy = d.tproxyRouteCleanupHealthyLocked()
			gotRoute := d.route
			gotReleaseNil := d.routeRelease == nil
			d.mu.Unlock()

			assert.True(t, gotCleanupHealthy, "route cleanup should be healthy after watchdog retry")
			if len(tt.nextIngress) == 0 {
				assert.True(t, released)
				assert.True(t, gotReleaseNil)
			} else {
				want := netfilter.TProxyRoute{Mark: mark, Table: table, Interfaces: tt.nextIngress}
				assert.True(t, held.Equal(want), "kernel lease %v != want %v", held.Interfaces, want.Interfaces)
				assert.True(t, gotRoute.Equal(want), "daemon route %v != want %v", gotRoute.Interfaces, want.Interfaces)
			}
		})
	}
}

func TestCommitWatchdogNeighborPlanPostCommitRouteCleanupFailureKeepsFirewall(t *testing.T) {
	const (
		nft    = model.FirewallBackendNFTables
		tproxy = model.InterceptTProxy
		mark   = uint32(0x2000)
		table  = 101
	)
	pruneErr := errors.New("transient netlink EBUSY")

	for _, ndmsChanged := range []bool{true, false} {
		t.Run(fmt.Sprintf("ndmsChanged=%v", ndmsChanged), func(t *testing.T) {
			cfg := &model.Config{
				LAN:       model.LAN{Interface: "br0"},
				Intercept: model.Intercept{Mode: tproxy, FWMark: mark, RouteTable: table},
			}
			prior := netfilter.Plan{Backend: nft, Mode: tproxy, FWMark: mark, UDPPort: 19081, TCPPort: 19080, DNSPort: 1053, Interfaces: []string{"br0", "br1"}}
			next := netfilter.Plan{Backend: nft, Mode: tproxy, FWMark: mark, UDPPort: 19081, TCPPort: 19080, DNSPort: 1053, Interfaces: []string{"br0"}}

			held := netfilter.TProxyRoute{Mark: mark, Table: table, Interfaces: []string{"br0", "br1"}}
			failPrune := true
			detached := false

			d := New(Options{Log: slog.New(slog.DiscardHandler)})
			d.cfg = cfg
			d.plan = prior
			d.planOn = true
			d.ingressInstalled = true
			d.route = held
			d.routeLease = &netfilter.TProxyRouteLease{}
			d.routeRelease = func() error { return nil }
			d.reconcileTProxyRoute = func(_ *netfilter.TProxyRouteLease, route netfilter.TProxyRoute) error {
				if failPrune && slices.Equal(route.Interfaces, []string{"br0"}) {
					return pruneErr
				}
				held = route
				return nil
			}
			d.checkTProxyRoute = func(route netfilter.TProxyRoute) (bool, error) {
				return held.Equal(route), nil
			}
			d.retireLegacyTProxyRoute = func(netfilter.TProxyRoute) error { return nil }

			runner := firewallPlanRunner{
				run: func(_ context.Context, input, name string, args ...string) error {
					if name == "nft" && slices.Equal(args, []string{"-f", "-"}) && !strings.Contains(input, "table ip keenproxy {") {
						detached = true
					}
					return nil
				},
				capture: func(_ context.Context, name string, args ...string) ([]byte, error) {
					switch {
					case name == "nft" && slices.Equal(args, []string{"-j", "-a", "list", "tables"}):
						return []byte(`{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}},{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"keenproxy-managed-v1"}}]}`), nil
					case name == "nft" && slices.Equal(args, []string{"-j", "-a", "-s", "list", "table", "ip", "keenproxy"}):
						hooks := strings.Replace(nftLifecycleInstalled, `"right":"br-lan"`, `"right":"br0"`, 1)
						hooks = strings.TrimSuffix(hooks, "]}") + `,{"chain":{"family":"ip","table":"keenproxy","name":"udp_tproxy","type":"filter","hook":"prerouting","prio":-97,"policy":"accept","handle":11}}]}`
						return []byte(hooks), nil
					default:
						return nil, fmt.Errorf("unexpected output %s %v", name, args)
					}
				},
			}
			d.opt.Firewall = &netfilter.Firewall{Run: runner}

			routing := ndmsRouting{profiles: map[string]bool{"p1": true}}
			d.mu.Lock()
			d.commitWatchdogNeighborPlanLocked(t.Context(), next, devices.Neighbors{}, routing, ndmsChanged, false)
			gotPlan := d.plan
			gotInstalled := d.ingressInstalled
			gotDepPending := d.dependenciesPending
			gotAccepted := d.ndms.accepted
			gotLastErr := d.firewallRun.lastError
			gotCleanupHealthy := d.tproxyRouteCleanupHealthyLocked()
			d.mu.Unlock()

			assert.False(t, detached, "verified firewall must not be detached on post-commit route cleanup failure")
			assert.Equal(t, next.Interfaces, gotPlan.Interfaces, "new plan must be kept")
			assert.True(t, gotInstalled, "verified firewall must stay installed")
			assert.False(t, gotDepPending)
			if ndmsChanged {
				assert.Equal(t, routing, gotAccepted, "NDMS routing must be accepted once firewall is verified")
			}
			assert.Equal(t, "route_cleanup_failed", gotLastErr)
			assert.False(t, gotCleanupHealthy, "watchdog must see unhealthy route cleanup so it retries")

			failPrune = false
			d.mu.Lock()
			d.checkFirewall(t.Context(), "watchdog")
			gotCleanupHealthy = d.tproxyRouteCleanupHealthyLocked()
			gotRoute := d.route
			d.mu.Unlock()

			want := netfilter.TProxyRoute{Mark: mark, Table: table, Interfaces: []string{"br0"}}
			assert.True(t, gotCleanupHealthy)
			assert.True(t, held.Equal(want), "kernel lease %v != want %v", held.Interfaces, want.Interfaces)
			assert.True(t, gotRoute.Equal(want), "daemon route %v != want %v", gotRoute.Interfaces, want.Interfaces)
		})
	}
}

// Check phase order and outcome, not the incidental duration measurements.
func assertProtectedInterceptionTiming(t *testing.T, data []byte, want []string, routeFailed, firewallFailed bool) {
	t.Helper()
	var got []string
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var event struct {
			Phase string `json:"phase"`
			OK    *bool  `json:"ok"`
		}
		require.NoError(t, json.Unmarshal(line, &event), "invalid startup timing")
		if len(got)%2 == 0 {
			assert.Nil(t, event.OK, "startup phase finished before it started")
		} else {
			failed := (event.Phase == "firewall" && firewallFailed) || (event.Phase == "TPROXY policy route" && routeFailed)
			if assert.NotNil(t, event.OK, "startup phase %q has wrong finished status", event.Phase) {
				assert.Equal(t, !failed, *event.OK, "startup phase %q has wrong finished status", event.Phase)
			}
		}
		got = append(got, event.Phase)
	}
	assert.Equal(t, want, got, "startup phases")
}

func TestProtectedApplyRestartDeferralKeepsActiveDependencies(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.DNS.FirefoxCanary = true
	cfg.System.MemoryLimitMiB = new(model.MemoryLimitMiB(250))
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
	t.Cleanup(d.shutdown)
	require.NoError(t, d.Apply(t.Context(), cfg))
	before := d.Config()
	dnsAddr := d.Status(t.Context()).DNS
	generation := d.eng.Generation()

	next := d.Config()
	next.Intercept.TCPPort = freeRedirectTCPPort(t)
	next.DNS.FirefoxCanary = false
	next.System.MemoryLimitMiB = new(model.MemoryLimitMiB(400))
	busy := engine.WithRestartGate(t.Context(), func() bool { return false })
	require.ErrorIs(t, d.Apply(busy, next), engine.ErrRestartDeferred, "busy Apply")

	requireLimit(t, 250*memoryMiB)
	got := d.Config()
	require.Equal(t, before.Revision, got.Revision, "deferral changed the committed config")
	require.Equal(t, before.Intercept.TCPPort, got.Intercept.TCPPort, "deferral changed the committed config")
	require.Equal(t, 1, runner.applyCalls, "deferral replaced active interception")
	require.True(t, d.eng.Generation() == generation, "deferral restarted core")
	client := &dns.Client{Net: "tcp", Timeout: time.Second}
	res, _, err := client.Exchange(new(dns.Msg).SetQuestion("use-application-dns.net.", dns.TypeAAAA), dnsAddr)
	require.NoError(t, err, "old DNS policy no longer admitted queries after deferral")
	require.Equal(t, dns.RcodeNameError, res.Rcode, "old DNS policy no longer admitted queries after deferral: response=%v", res)
}

func TestProtectedApplyReleasesNativeRouteOnlyAfterCommit(t *testing.T) {
	for _, tt := range []struct {
		name        string
		failCommit  bool
		failRelease bool
		want        []string
	}{
		{name: "committed", want: []string{"commit", "release"}},
		{name: "rejected commit", failCommit: true, want: []string{"commit", "commit", "release"}},
		{name: "failed release", failRelease: true, want: []string{"commit", "release", "commit", "release"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			holdMemoryLimit(t)
			ctx := t.Context()
			// Reserve DNS on both transports before selecting the redirect range.
			udp, tcp := listenDNSPair(t)
			defer udp.Close()
			defer tcp.Close()
			cfg := quietConfig(t)
			cfg.Firewall.Backend = model.FirewallBackendNFTables
			cfg.LAN.Interface = "br-lan"
			cfg.DNS.Listen = tcp.Addr().String()
			runner := &nativeLifecycleRunner{dnsPort: netip.MustParseAddrPort(cfg.DNS.Listen).Port()}
			d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
			d.opt.Firewall.IPTables = filepath.Join(t.TempDir(), "no-iptables")
			d.runCtx = ctx
			t.Cleanup(d.shutdown)
			require.NoError(t, errors.Join(udp.Close(), tcp.Close()))
			require.NoError(t, d.Apply(ctx, cfg))

			// A prior native redirect commit can still hold a TPROXY lease
			// when route cleanup failed. Model that kernel boundary directly.
			failure := errors.New("synthetic native transition failure")
			var events []string
			var releases int
			d.route = tproxyRouteFor(cfg, cfg.LAN.IngressInterfaces())
			d.routeReleasePending = true
			d.routeRelease = func() error {
				events = append(events, "release")
				releases++
				if tt.failRelease && releases == 1 {
					return failure
				}
				return nil
			}
			runner.onCommit = func(string) {
				events = append(events, "commit")
				runner.commitErr = nil
				if tt.failCommit && runner.nftCommits == 2 {
					runner.commitErr = failure
				}
			}
			before := d.Config()
			next := d.Config()
			next.DNS.FirefoxCanary = !before.DNS.FirefoxCanary
			err := d.Apply(ctx, next)
			assert.Equal(t, tt.want, events, "kernel operations")
			got := d.Config()
			if tt.failCommit || tt.failRelease {
				var rollback *ApplyRollbackError
				assert.ErrorIs(t, err, failure, "Apply should return original failure")
				assert.False(t, errors.As(err, &rollback), "Apply should roll back cleanly, got %v", err)
				if tt.failCommit {
					assert.ErrorIs(t, err, errInstallInterception, "Apply misclassified the failure")
				} else {
					assert.NotErrorIs(t, err, errInstallInterception, "Apply misclassified the failure")
				}
				assert.Equal(t, before.Revision, got.Revision, "failed Apply advanced the committed DNS policy")
				assert.Equal(t, before.DNS.FirefoxCanary, got.DNS.FirefoxCanary, "failed Apply advanced the committed DNS policy")
			} else {
				assert.NoError(t, err, "Apply did not commit the new DNS policy")
				assert.NotEqual(t, before.Revision, got.Revision, "Apply did not commit the new DNS policy")
				assert.Equal(t, next.DNS.FirefoxCanary, got.DNS.FirefoxCanary, "Apply did not commit the new DNS policy")
			}
			assert.Equal(t, "active", d.FirewallStatus(ctx).State, "native firewall did not settle")
			assert.Nil(t, d.routeRelease, "route lease did not settle")
			assert.False(t, d.routeReleasePending, "route lease release still pending")
		})
	}
}

func TestProtectedCorePreparationFailuresRegression(t *testing.T) {
	for _, tt := range []struct {
		name        string
		badMemory   bool
		blockWrite  bool
		wantStage   string
		wantDecoded bool
	}{
		{name: "invalid memory stops before dependency publication", badMemory: true, wantStage: "system.memory_limit_mib: value cannot be applied"},
		{name: "rule set write error takes precedence over decoding", blockWrite: true, wantStage: "publish rule sets"},
		{name: "decode error retains pending dependencies", wantStage: "sing-box apply", wantDecoded: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			previous := &model.Config{Revision: "accepted"}
			draft := &model.Config{Revision: "draft"}
			if tt.badMemory {
				draft.System.MemoryLimitMiB = new(model.MemoryLimitMiB(0))
			}
			// A regular parent file makes MkdirAll fail without relying on UID.
			dir := t.TempDir()
			if tt.blockWrite {
				blocker := filepath.Join(dir, "blocker")
				require.NoError(t, os.WriteFile(blocker, []byte("fixture"), 0o600))
				dir = filepath.Join(blocker, "rules")
			}
			var logs bytes.Buffer
			limit := debug.SetMemoryLimit(-1)
			t.Cleanup(func() {
				if debug.SetMemoryLimit(-1) != limit {
					debug.SetMemoryLimit(limit)
				}
			})
			d := &Daemon{
				cfg:           previous,
				opt:           Options{RuleSetDir: dir},
				log:           slog.New(slog.NewTextHandler(&logs, nil)),
				domainRuntime: domainRuntime{domains: domaincache.New(time.Now)},
				apply: applyRuntime{
					memoryDefault: limit,
					memoryActive:  limit,
					coreRestarted: true,
				},
				interceptionRuntime: interceptionRuntime{
					planPending:            true,
					dnsResumeAfterFirewall: true,
				},
			}
			d.live.Store(previous)
			oldMatcher := compile.NewDNSFallbackMatcher(previous)
			d.domainFallback.Store(oldMatcher)
			oldFake := &fakeIPState{}
			d.fakeIP.Store(oldFake)
			oldMetadata := &routeMetadata{cfg: previous}
			d.apply.activeRouteMetadata.Store(oldMetadata)
			d.resetDomainGeneration()
			oldGeneration := d.domainGeneration.Load()
			t.Cleanup(func() { d.domainGeneration.Load().cancel() })
			d.dnsAdmission.Resume()
			t.Cleanup(d.dnsAdmission.Suspend)

			// Invalid JSON prevents construction or startup even if a preceding
			// rejection is accidentally bypassed.
			const name, contents = "fixture.json", `{"version":3,"rules":[]}`
			out := compile.Output{SingBox: []byte("{"), RuleSets: map[string][]byte{name: []byte(contents)}}
			memoryStaged := false
			d.mu.Lock()
			restarted, err := d.applyProtectedCoreLocked(t.Context(), previous, draft, out, false, startupTiming{log: d.log}, &memoryStaged)
			d.mu.Unlock()
			var stage *configStageError
			require.False(t, restarted, "core restarted on failure: %v", err)
			require.ErrorAs(t, err, &stage, "core error missing stage")
			require.Equal(t, tt.wantStage, stage.reason, "core stage reason")
			if tt.wantDecoded {
				assert.ErrorIs(t, err, ErrEngineApply, "error classification")
			} else {
				assert.NotErrorIs(t, err, ErrEngineApply, "error classification")
			}
			if tt.badMemory {
				assert.ErrorIs(t, err, errMemoryLimit, "error classification")
			} else {
				assert.NotErrorIs(t, err, errMemoryLimit, "error classification")
			}
			if tt.blockWrite {
				var pathErr *fs.PathError
				if assert.ErrorAs(t, err, &pathErr, "rule set stage lost the private filesystem error") {
					assert.Equal(t, filepath.Dir(dir), pathErr.Path, "rule set stage lost the private filesystem error")
				}
			}
			if tt.wantDecoded {
				assert.True(t, strings.HasPrefix(err.Error(), "sing-box configuration:"), "core did not reach config decoding: %v", err)
			}
			assert.Same(t, previous, d.live.Load(), "failed core Apply changed the accepted configuration")
			assert.Same(t, oldMatcher, d.domainFallback.Load(), "failed core Apply changed the DNS matcher")
			assert.Same(t, oldMetadata, d.apply.activeRouteMetadata.Load(), "failed core Apply changed the route metadata")
			assert.Equal(t, limit, d.apply.memoryActive, "failed core Apply changed the active memory budget")
			assert.Equal(t, limit, debug.SetMemoryLimit(-1), "failed core Apply changed the runtime memory budget")
			if tt.badMemory {
				require.False(t, memoryStaged, "memory rejection disturbed memoryStaged")
				require.False(t, d.dependenciesPending, "memory rejection disturbed dependenciesPending")
				require.Same(t, previous, d.cfg, "memory rejection disturbed active cfg")
				require.Same(t, oldFake, d.fakeIP.Load(), "memory rejection disturbed fakeIP")
				require.True(t, d.dnsResumeAfterFirewall, "memory rejection disturbed dnsResumeAfterFirewall")
				require.True(t, d.planPending, "memory rejection disturbed planPending")
				require.True(t, d.apply.coreRestarted, "memory rejection disturbed coreRestarted")
				require.NoError(t, oldGeneration.ctx.Err(), "memory rejection canceled domain generation")
			} else {
				require.True(t, memoryStaged, "late failure did not keep memoryStaged")
				require.True(t, d.dependenciesPending, "late failure did not keep dependenciesPending")
				require.Same(t, draft, d.cfg, "late failure did not keep staged cfg")
				require.Nil(t, d.fakeIP.Load(), "late failure did not clear fakeIP")
				require.False(t, d.dnsResumeAfterFirewall, "late failure did not clear dnsResumeAfterFirewall")
				require.False(t, d.planPending, "late failure did not clear planPending")
				require.False(t, d.apply.coreRestarted, "late failure did not clear coreRestarted")
				require.Error(t, oldGeneration.ctx.Err(), "late failure did not cancel old domain generation")
			}

			raw, readErr := os.ReadFile(filepath.Join(dir, name))
			if tt.wantDecoded {
				assert.NoError(t, readErr, "configuration decoding preceded publishing its rule set")
				assert.Equal(t, contents, string(raw), "configuration decoding preceded publishing its rule set")
			}
			if tt.badMemory {
				assert.ErrorIs(t, readErr, fs.ErrNotExist, "memory rejection published a rule set: %q", raw)
			}
			corePhases := strings.Count(logs.String(), `phase="sing-box apply"`)
			if tt.wantDecoded {
				assert.Equal(t, 2, corePhases, "decode failure is missing its start/failure diagnostics: %s", logs.String())
				assert.True(t, protectedCoreFinished(logs.String(), "ok=false"), "decode failure is missing its start/failure diagnostics: %s", logs.String())
			} else {
				assert.Zero(t, corePhases, "core reported a start phase before dependency preparation succeeded: %s", logs.String())
			}
		})
	}
}

func protectedCoreFinished(log, outcome string) bool {
	for line := range strings.SplitSeq(log, "\n") {
		if strings.Contains(line, "startup phase finished") && strings.Contains(line, `phase="sing-box apply"`) &&
			strings.HasSuffix(line, " "+outcome) {
			return true
		}
	}
	return false
}

func TestMACOnlyOffExclusionTransitionsRegression(t *testing.T) {
	off := model.Client{MAC: "02:1a:2b:3c:4d:5e", Mode: model.ModeOff}
	same := model.Client{MAC: "02-1A-2B-3C-4D-5E", Mode: model.ModeOff, Name: "Renamed device"}
	other := model.Client{MAC: "02:1a:2b:3c:4d:5f", Mode: model.ModeOff}
	static := model.Client{MAC: off.MAC, Mode: model.ModeOff, IP: "192.0.2.10"}
	split := model.Client{MAC: off.MAC, Mode: model.ModeSplit}
	invalid := model.Client{MAC: "not-a-mac", Mode: model.ModeOff}
	for _, tt := range []struct {
		name   string
		before []model.Client
		after  []model.Client
		want   bool
	}{
		{name: "nothing to refresh", after: []model.Client{}},
		{name: "new MAC without prior config", after: []model.Client{off}, want: true},
		{name: "identical clients", before: []model.Client{off}, after: []model.Client{off}},
		{name: "same identity despite formatting and metadata", before: []model.Client{off}, after: []model.Client{same}},
		{name: "prior Off removed", before: []model.Client{off}},
		{name: "prior Off switches to static IP", before: []model.Client{off}, after: []model.Client{static}},
		{name: "prior Off switches to split", before: []model.Client{off}, after: []model.Client{split}},
		{name: "new static Off never needs ARP", before: []model.Client{other}, after: []model.Client{static}},
		{name: "new split without IP never needs ARP", before: []model.Client{other}, after: []model.Client{split}},
		{name: "static Off now needs ARP", before: []model.Client{static}, after: []model.Client{off}, want: true},
		{name: "split now needs ARP", before: []model.Client{split}, after: []model.Client{off}, want: true},
		{name: "invalid entry is not an identity", before: []model.Client{off}, after: []model.Client{invalid}},
		{name: "invalid prior entry cannot satisfy new request", before: []model.Client{invalid}, after: []model.Client{off}, want: true},
		{name: "unchanged first identity does not hide a new one", before: []model.Client{off}, after: []model.Client{same, other}, want: true},
		{name: "reordered exclusions introduce no new identity", before: []model.Client{off, other}, after: []model.Client{other, same}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var previous *model.Config
			if tt.before != nil {
				previous = &model.Config{Clients: tt.before}
			}
			assert.Equal(t, tt.want, addsMACOnlyOff(previous, tt.after), "requires fresh ARP")
		})
	}
}

func TestProtectedDNSReusesListenerUntilPolicyChanges(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	d.mu.Lock()
	defer d.mu.Unlock()
	defer d.closeDNSLocked()
	d.dnsAdmission.Resume()

	client := &dns.Client{Net: "tcp", Timeout: time.Second}
	reconcile := func(cfg *model.Config) {
		t.Helper()
		d.cfg = cfg
		require.NoError(t, d.reconcileProtectedDNSLocked(cfg, 0, netfilter.Plan{}, false, false, startupTiming{}))
		require.NotNil(t, d.dns, "reconciliation left DNS without a listener")
	}
	checkCanary := func(conn *dns.Conn, step string, want int) {
		t.Helper()
		req := new(dns.Msg).SetQuestion("use-application-dns.net.", dns.TypeAAAA)
		resp, _, err := client.ExchangeWithConnContext(t.Context(), req, conn)
		require.NoError(t, err, "%s: want an empty %s response, got %v", step, dns.RcodeToString[want], resp)
		require.NotNil(t, resp, "%s: want an empty %s response", step, dns.RcodeToString[want])
		require.Equal(t, want, resp.Rcode, "%s: want an empty %s response, got %v", step, dns.RcodeToString[want], resp)
		require.Empty(t, resp.Answer, "%s: want an empty %s response, got %v", step, dns.RcodeToString[want], resp)
	}

	cfg := &model.Config{DNS: model.DNS{Listen: "127.0.0.1:0", FirefoxCanary: true}}
	reconcile(cfg) // There is no old listener or policy to compare on startup.
	first, err := client.Dial(d.dns.Addr())
	require.NoError(t, err)
	defer first.Close()
	checkCanary(first, "fresh listener", dns.RcodeNameError)

	firewallOnly := *cfg
	firewallOnly.DNS.BypassSources = []string{"192.0.2.9"}
	reconcile(&firewallOnly)
	checkCanary(first, "existing stream after firewall-only change", dns.RcodeNameError)
	first.Close()

	changed := firewallOnly
	changed.DNS.FirefoxCanary = false
	reconcile(&changed)
	current, err := client.Dial(d.dns.Addr())
	require.NoError(t, err)
	defer current.Close()
	checkCanary(current, "updated listener policy", dns.RcodeSuccess)
}

func TestProtectedDNSClosesBothTransportsWithoutFakeIPIngress(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	d.mu.Lock()
	defer d.mu.Unlock()
	defer d.closeDNSLocked()
	cfg := &model.Config{DNS: model.DNS{Listen: "127.0.0.1:0"}}
	d.cfg = cfg
	require.NoError(t, d.startDNS(0))
	addr := d.dns.Addr()
	require.NoError(t, d.reconcileProtectedDNSLocked(cfg, 0, netfilter.Plan{FakeIP: true}, false, false, startupTiming{}))
	assert.Nil(t, d.dns, "FakeIP without eligible ingress left a DNS listener installed")
	packet, err := net.ListenPacket("udp4", addr)
	if assert.NoError(t, err, "FakeIP without eligible ingress did not release UDP") {
		defer packet.Close()
	}
	stream, err := net.Listen("tcp4", addr)
	if assert.NoError(t, err, "FakeIP without eligible ingress did not release TCP") {
		defer stream.Close()
	}
}

// protectedPreparationRunner never executes a command. Its inventory includes
// the accepted table only when native interception already exists.
type protectedPreparationRunner struct {
	calls                []string
	dryRunErr, detachErr error
	nativeInstalled      bool
}

func (r *protectedPreparationRunner) Capture(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, "inspect")
	if name != "nft" || !slices.Equal(args, []string{"-j", "-a", "list", "tables"}) {
		return nil, errors.New("unexpected synthetic inventory query")
	}
	if r.nativeInstalled {
		return []byte(`{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}},{"table":{"family":"ip","name":"keenproxy","handle":37,"comment":"keenproxy-managed-v1"}}]}`), nil
	}
	return []byte(`{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}}]}`), nil
}

func (r *protectedPreparationRunner) Run(_ context.Context, input, name string, args ...string) error {
	switch {
	case name == "nft" && slices.Equal(args, []string{"-c", "-f", "-"}) &&
		strings.Contains(input, "create table ip keenproxy "):
		r.calls = append(r.calls, "nft check")
		return r.dryRunErr
	case name == "synthetic-iptables" && len(args) == 5 && args[3] == "-S":
		r.calls = append(r.calls, args[2]+"/"+args[4])
		return nil
	case name == "synthetic-restore" && slices.Equal(args, []string{"-w", "--noflush", "--test"}) &&
		strings.Contains(input, "*nat\n"):
		r.calls = append(r.calls, "iptables check")
		return r.dryRunErr
	case name == "nft" && slices.Equal(args, []string{"-f", "-"}) && input == "delete table ip handle 37\n":
		r.calls = append(r.calls, "detach native")
		if r.detachErr == nil {
			r.nativeInstalled = false
		}
		return r.detachErr
	default:
		r.calls = append(r.calls, "unexpected")
		return errors.New("unexpected synthetic firewall command")
	}
}

func TestProtectedFirewallPreparationRegression(t *testing.T) {
	failure := errors.New("synthetic validation rejection")
	detachFailure := errors.New("synthetic native detach failure")
	reverseCheck := []string{"nat/PREROUTING", "filter/FORWARD", "filter/INPUT", "iptables check"}
	reverseDetach := append(slices.Clone(reverseCheck), "inspect", "detach native")
	for _, tc := range []struct {
		name                              string
		native, reverse, preflight        bool
		blocked, pending                  bool
		checkErr, detachErr, wantErr      error
		wantCause                         error
		wantStage                         string
		wantCalls                         []string
		wantDetach, wantForget, wantRoute bool
	}{
		{name: "native_check", native: true, preflight: true, wantCalls: []string{"inspect", "nft check"}},
		{name: "native_check_rejects", native: true, preflight: true, checkErr: failure,
			wantErr: failure, wantCause: errNFTPreflight, wantStage: "native nftables preflight", wantCalls: []string{"inspect", "nft check"}},
		{name: "native_reuse", native: true},
		{name: "legacy_reuse", preflight: true},
		{name: "reverse_check_rejects_before_cleanup", reverse: true, preflight: true, blocked: true, pending: true,
			checkErr: failure, wantErr: failure, wantCause: errIPTablesPreflight, wantStage: "iptables migration preflight", wantCalls: reverseCheck},
		{name: "reverse_live", reverse: true, preflight: true, wantCalls: reverseCheck},
		{name: "reverse_live_pending", reverse: true, preflight: true, pending: true, wantDetach: true, wantCalls: reverseDetach},
		{name: "reverse_live_pending_failure", reverse: true, preflight: true, pending: true, detachErr: detachFailure,
			wantErr: detachFailure, wantStage: "detach residual native interception rules", wantCalls: reverseDetach},
		{name: "reverse_blocked_pending", reverse: true, preflight: true, blocked: true, pending: true,
			wantDetach: true, wantForget: true, wantRoute: true, wantCalls: reverseDetach},
		{name: "reverse_blocked_pending_failure", reverse: true, preflight: true, blocked: true, pending: true,
			detachErr: detachFailure, wantErr: detachFailure, wantCalls: reverseDetach},
		{name: "reverse_reuse_cleans_pending", reverse: true, pending: true, wantDetach: true, wantCalls: []string{"inspect", "detach native"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previous := &model.Config{}
			candidate := &model.Config{}
			if tc.reverse {
				previous.Firewall.Backend = model.FirewallBackendNFTables
			}
			if tc.native {
				candidate.Firewall.Backend = model.FirewallBackendNFTables
			} else {
				candidate.Firewall.Backend = model.FirewallBackendIPTables
			}
			r := &protectedPreparationRunner{dryRunErr: tc.checkErr, detachErr: tc.detachErr, nativeInstalled: tc.reverse}
			d := &Daemon{
				cfg: previous,
				log: slog.New(slog.DiscardHandler),
				opt: Options{Firewall: &netfilter.Firewall{Run: r, IPTables: "synthetic-iptables", Restore: "synthetic-restore"}},
				interceptionRuntime: interceptionRuntime{
					plan:                netfilter.Plan{Backend: previous.Firewall.Backend, Interfaces: []string{"fixture-old"}},
					planOn:              tc.reverse,
					ingressInstalled:    tc.reverse,
					planDetachPending:   tc.pending,
					routeReleasePending: tc.blocked,
				},
			}
			if tc.blocked {
				d.apply.startupBlocked = make(chan struct{})
			}
			releases := 0
			d.routeRelease = func() error { releases++; return nil }
			if tc.wantRoute {
				d.routeRelease = func() error {
					releases++
					assert.False(t, r.nativeInstalled, "route released before the residual native table was retired")
					assert.Empty(t, d.plan.Backend, "route released before the residual native table was retired")
					assert.False(t, d.planDetachPending, "route released before the residual native table was retired")
					return nil
				}
			}
			plan := netfilter.Plan{Backend: candidate.Firewall.Backend, Mode: model.InterceptRedirect, TCPPort: 10500, DNSPort: 10501}
			d.mu.Lock()
			err := d.prepareProtectedFirewallLocked(t.Context(), candidate, plan, tc.preflight)
			d.mu.Unlock()
			if tc.wantErr == nil {
				assert.NoError(t, err, "preparation error")
			} else {
				assert.ErrorIs(t, err, tc.wantErr, "preparation error cause")
			}
			if tc.wantCause != nil {
				assert.ErrorIs(t, err, tc.wantCause, "preparation error classification")
			}
			var staged *configStageError
			if tc.wantStage != "" {
				if assert.ErrorAs(t, err, &staged, "preparation stage") {
					assert.Equal(t, tc.wantStage, staged.reason, "preparation stage")
				}
			} else {
				assert.False(t, errors.As(err, &staged), "unexpected preparation stage %v", staged)
			}
			assert.Equal(t, tc.wantCalls, r.calls, "firewall operations")
			assert.Equal(t, tc.reverse && !tc.wantDetach, r.nativeInstalled, "nativeInstalled")
			assert.Equal(t, tc.reverse && !tc.wantDetach, d.planOn, "planOn")
			assert.Equal(t, tc.pending && !tc.wantDetach, d.planDetachPending, "planDetachPending")
			assert.Equal(t, tc.wantForget, len(d.plan.Interfaces) == 0, "plan.Interfaces cleared: %v", d.plan.Interfaces)
			assert.Equal(t, tc.wantRoute, releases == 1, "route releases = %d", releases)
			assert.Equal(t, tc.wantRoute, d.routeRelease == nil, "routeRelease cleared")
			assert.Equal(t, tc.blocked && !tc.wantRoute, d.routeReleasePending, "routeReleasePending")
			assert.Same(t, previous, d.cfg, "cfg changed")
		})
	}
}
