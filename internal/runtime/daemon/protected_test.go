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

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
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
