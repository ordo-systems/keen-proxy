package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type scopeRecoveryRunner struct {
	watchdogRunner
	nft            string
	detaches       int
	scopePresent   bool
	removeAttempts int
	removeFailures int
}

func (r *scopeRecoveryRunner) Run(ctx context.Context, input, name string, args ...string) error {
	if name == "nft" {
		if input != "" {
			r.nft = input
			if strings.Contains(input, "table ip keenproxy_scope {") {
				r.scopePresent = true
			} else {
				r.removeAttempts++
				if r.removeFailures > 0 {
					r.removeFailures--
					return errors.New("synthetic nft cleanup failure")
				}
				r.scopePresent = false
			}
		}
		return ctx.Err()
	}
	if name == "iptables" && len(args) > 3 && args[3] == "-D" {
		r.detaches++
	}
	return r.watchdogRunner.Run(ctx, input, name, args...)
}

func (r *scopeRecoveryRunner) Capture(_ context.Context, name string, args ...string) ([]byte, error) {
	if name == "nft" && slices.Equal(args, []string{"list", "tables"}) {
		return []byte("table inet fw4\n"), nil
	}
	return nil, errors.New("unexpected nft query")
}

func scopeRecoveryConfig(t *testing.T, tcpPort uint16) *model.Config {
	t.Helper()
	cfg := quietConfig(t)
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.LAN.Interface, cfg.LAN.AdditionalInterfaces = "br-home", []string{"br-work"}
	cfg.OpenWrtScope = &model.OpenWrtScope{
		Ingress: "br-work", Group: "Work", DNSListen: "192.168.7.5:15354",
		DNSUpstream: "udp://10.77.0.53", TCPPort: tcpPort, ReplyMark: 12,
	}
	cfg.Groups = []model.Group{{Name: "Work", Target: "work-vpn", Entries: []string{"work.example", "10.77.0.0/24"}}}
	cfg.Connections = []model.Connection{{ID: "work-vpn", Type: model.ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "work-tunnel"}}}
	cfg.Networks = []model.Network{{Name: "Ordinary", CIDR: "192.168.7.0/24", Mode: model.ModeSplit}}
	cfg.Clients = []model.Client{{MAC: "02:00:00:00:00:06", IP: "192.168.7.6", Mode: model.ModeOff}}
	return cfg
}

func scopeRecoveryDaemon(t *testing.T, tcpPort uint16, guarded bool) (*Daemon, *scopeRecoveryRunner, topology.Topology) {
	t.Helper()
	runner := &scopeRecoveryRunner{}
	d := newMemoryDaemon(t, "", runner)
	t.Cleanup(d.shutdown)
	d.cfg = scopeRecoveryConfig(t, tcpPort)
	topology := topology.Topology{
		Ingress: topology.IngressSelection{Interfaces: d.cfg.LAN.IngressInterfaces()}, ScopeIfIndex: 2,
	}
	active, err := d.compileConfigLocked(d.cfg, topology, ndmsRouting{})
	require.NoError(t, err)
	d.installedScope = active.Plan
	ordinary, err := d.compileRuntimeConfigLocked(d.cfg, topology, ndmsRouting{}, compile.ScopeGuardDropTCP)
	require.NoError(t, err)
	require.NoError(t, d.publishCompiledLocked(ordinary))
	_, err = d.applyCoreLocked(t.Context(), ordinary.SingBox)
	require.NoError(t, err)
	// Use real ordinary sockets on every platform, including where binding
	// the Linux-only scoped inlet is unsupported. The runner models the
	// accepted scope table independently of the embedded core.
	d.dns, d.dnsPolicy = startScopeRecoveryDNS(t, d), d.cfg
	d.dnsAdmission.Resume()
	d.plan, d.topology = active.Plan, topology
	if guarded {
		d.plan = ordinary.Plan
	} else {
		d.scopeBoundIfIndex = topology.ScopeIfIndex
		d.dnsScoped = startScopeRecoveryDNS(t, d)
	}
	require.NoError(t, d.installFirewall(t.Context()))
	return d, runner, topology
}

func startScopeRecoveryDNS(t *testing.T, d *Daemon) *dnsfront.Server {
	t.Helper()
	server := dnsfront.New(d.dnsListenerConfig())
	require.NoError(t, server.Start())
	return server
}

func assertGuardedScopeWithOrdinaryCore(t *testing.T, d *Daemon, runner *scopeRecoveryRunner, topology topology.Topology) {
	t.Helper()
	require.True(t, d.planOn, "ordinary plan was not kept during scope degradation")
	require.False(t, d.planPending)
	require.False(t, d.dependenciesPending)
	require.True(t, d.plan.ScopeGuardOnly)
	require.Nil(t, d.dnsScoped)
	require.Zero(t, d.scopeBoundIfIndex)
	require.Zero(t, runner.detaches)
	require.True(t, slices.Equal(d.plan.Interfaces, topology.Ingress.Interfaces))
	require.True(t, slices.Equal(d.plan.ProtectedPrefixes, topology.ProtectedPrefixes))
	_, _, ok := d.eng.Outbound("direct")
	require.True(t, ok, "ordinary core or DNS was not restored")
	require.NotNil(t, d.dns)
	require.False(t, d.dnsResumeAfterFirewall)
	require.Contains(t, runner.nft, " drop", "scope firewall is not guarded")
	require.NotContains(t, runner.nft, " tproxy to ")
	require.NotContains(t, runner.nft, " dnat to ")
}

func TestScopeTopologyDNSAddressLossGuardsWithoutRemovingOrdinaryRules(t *testing.T) {
	d, runner, topology := scopeRecoveryDaemon(t, freeTCPPort(t), false)
	// This fixture runs only the ordinary core, independent of host support
	// for transparent TCP. Keep the synthetic bound-device state consistent.
	d.scopeBoundIfIndex = 0
	core, ordinaryDNS := d.eng.Generation(), d.dns
	topology.ScopeIfIndex = 0
	topology.ScopeUnavailable = "scoped DNS listen address is not assigned to ingress"
	noProbe := func(context.Context, *netfilter.OpenWrtScopePlan, int) error {
		require.FailNow(t, "attempted to rebind scoped TCP while its DNS address was unavailable")
		return nil
	}
	noDNS := func() error {
		require.FailNow(t, "attempted to bind unavailable scoped DNS")
		return nil
	}
	_, ok := d.reconcileTopologyLocked(t.Context(), topology, noProbe, noDNS)
	require.True(t, ok, "losing only the scoped DNS address interrupted reconciliation")
	require.True(t, d.plan.ScopeGuardOnly, "scope was not fenced after losing its DNS address")
	require.Nil(t, d.dnsScoped)
	require.Contains(t, runner.nft, " drop")
	require.NotContains(t, runner.nft, " dnat to ")
	require.True(t, d.eng.Generation() == core, "ordinary interception was disrupted by losing only the DNS address")
	require.Same(t, ordinaryDNS, d.dns)
	require.Zero(t, runner.detaches)
	require.Contains(t, runner.restoreInput, "-A KEENPROXY_TCP -i br-work -s 192.168.7.0/24 -p tcp -j REDIRECT")
}

func TestScopeTopologyCarrierConflictDropsScopedTCPAndRetriesOnReturn(t *testing.T) {
	d, runner, eligible := scopeRecoveryDaemon(t, freeTCPPort(t), false)
	core, ordinaryDNS := d.eng.Generation(), d.dns
	conflict := eligible
	conflict.ScopeIfIndex = 0
	conflict.ScopeCarrierConflict = true
	conflict.ScopeUnavailable = "scoped outbound interface is configured as WAN by alternate name"
	noProbe := func(context.Context, *netfilter.OpenWrtScopePlan, int) error {
		require.FailNow(t, "attempted to rebind scoped TCP while its carrier was excluded")
		return nil
	}
	noDNS := func() error {
		require.FailNow(t, "attempted to bind scoped DNS before the scope was usable")
		return nil
	}
	_, ok := d.reconcileTopologyLocked(t.Context(), conflict, noProbe, noDNS)
	require.True(t, ok, "carrier conflict interrupted ordinary reconciliation")
	assertGuardedScopeWithOrdinaryCore(t, d, runner, eligible)
	// The fixture starts with an ordinary-only core. Keeping scoped TCP would
	// attempt an unnecessary core restart (and a bind to the synthetic device).
	require.True(t, d.eng.Generation() == core, "the carrier conflict attempted to start a scoped inlet")
	require.Same(t, ordinaryDNS, d.dns)
	require.Contains(t, runner.restoreInput, "-A KEENPROXY_TCP -i br-work -s 192.168.7.0/24 -p tcp -j REDIRECT",
		"ordinary interception on the scope ingress was lost")

	probes := 0
	_, ok = d.reconcileTopologyLocked(t.Context(), eligible, func(_ context.Context, _ *netfilter.OpenWrtScopePlan, index int) error {
		probes++
		assert.Equal(t, eligible.ScopeIfIndex, index, "scoped TCP retry index")
		return syscall.EADDRINUSE
	}, noDNS)
	require.True(t, ok, "cleared carrier conflict did not allow a new bind attempt")
	require.Equal(t, 1, probes)
	assertGuardedScopeWithOrdinaryCore(t, d, runner, eligible)
}

func TestScopeTopologyProviderIngressDropsScopedTCPAndRetriesOnReturn(t *testing.T) {
	d, runner, topo := scopeRecoveryDaemon(t, freeTCPPort(t), false)
	ifIndex := topo.ScopeIfIndex
	topo.ScopeIfIndex = 0
	topo.Ingress = topology.IngressSelection{
		Interfaces: []string{"br-home"},
		Skipped:    []topology.IngressSkip{{Interface: "br-work", Reason: "provider default route"}},
	}
	topo.ProtectedInterfaces = map[string]string{"br-work": "provider default route"}
	noProbe := func(context.Context, *netfilter.OpenWrtScopePlan, int) error {
		require.FailNow(t, "attempted to rebind scoped TCP on protected ingress")
		return nil
	}
	noDNS := func() error {
		require.FailNow(t, "attempted to bind scoped DNS before the scope was usable")
		return nil
	}
	_, ok := d.reconcileTopologyLocked(t.Context(), topo, noProbe, noDNS)
	require.True(t, ok, "protected ingress interrupted ordinary reconciliation")
	assertGuardedScopeWithOrdinaryCore(t, d, runner, topo)
	_, applied, ok, scopeIngress := d.AppliedIngress()
	require.True(t, ok, "unexpected applied ingress for protected scope")
	require.Equal(t, []string{"br-home"}, applied.Interfaces)
	require.NotEmpty(t, applied.Reason("br-work"))
	require.Equal(t, "br-work", scopeIngress)

	topo.ScopeIfIndex = ifIndex
	topo.ProtectedInterfaces = nil
	topo.Ingress = topology.IngressSelection{Interfaces: []string{"br-home", "br-work"}}
	probes := 0
	_, ok = d.reconcileTopologyLocked(t.Context(), topo, func(_ context.Context, _ *netfilter.OpenWrtScopePlan, index int) error {
		probes++
		assert.Equal(t, ifIndex, index, "scoped TCP retry index")
		return syscall.EADDRINUSE
	}, noDNS)
	require.True(t, ok, "eligible scope did not retry TCP binding")
	require.Equal(t, 1, probes)
	assertGuardedScopeWithOrdinaryCore(t, d, runner, topo)
	require.Contains(t, runner.restoreInput, "-A KEENPROXY_TCP -i br-work -s 192.168.7.0/24 -p tcp -j REDIRECT",
		"ordinary interception did not return on the now-eligible scope ingress")
}

func TestScopeApplyRebindGuardsBeforePublicationWithoutDetachingJumps(t *testing.T) {
	d, runner, topology := scopeRecoveryDaemon(t, freeTCPPort(t), false)
	topology.ScopeIfIndex++
	// Stop at the publication boundary, before opening new platform-specific sockets.
	// Incoming traffic at that boundary must still hit the old ordinary entry jumps.
	d.opt.RuleSetDir = d.opt.ARPPath
	require.NoError(t, os.WriteFile(d.opt.RuleSetDir, nil, 0o600))
	err := d.applyProtectedLocked(t.Context(), d.cfg, topology, ndmsRouting{}, true)
	var pathErr *os.PathError
	require.ErrorAs(t, err, &pathErr, "Apply did not reach publication")
	require.Equal(t, d.opt.RuleSetDir, pathErr.Path)
	require.Zero(t, runner.detaches, "Apply detached ordinary entry jumps before publishing")
	require.False(t, runner.missing)
	require.Contains(t, runner.nft, " drop", "Apply did not fence the old scope before rebinding")
	require.NotContains(t, runner.nft, " dnat to ")
}

func TestScopeColdStartupAndApplyRejectUnavailableScope(t *testing.T) {
	for _, tc := range []struct {
		reason          string
		carrierConflict bool
	}{
		{reason: "scoped DNS listen address is not assigned to ingress"},
		{reason: "scoped outbound interface is configured as WAN by alternate name", carrierConflict: true},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			checkScopeActivationRejectsUnavailable(t, tc.reason, tc.carrierConflict)
		})
	}
}

func checkScopeActivationRejectsUnavailable(t *testing.T, reason string, carrierConflict bool) {
	t.Helper()
	cfg := scopeRecoveryConfig(t, 10594)
	cfg.Intercept.Mode = model.InterceptTProxy
	cfg.Intercept.TCPPort = 10595
	runner := &scopeRecoveryRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		return kmods.TProxyReadiness{State: kmods.TProxyReady}
	}
	d.readTopology = func(cfg *model.Config) (topology.Topology, error) {
		return topology.Topology{
			Ingress:              topology.IngressSelection{Interfaces: cfg.LAN.IngressInterfaces()},
			ScopeUnavailable:     reason,
			ScopeCarrierConflict: carrierConflict,
		}, nil
	}
	var activationErr error
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), func(ctx context.Context, cfg *model.Config) error {
		activationErr = d.applyLocked(ctx, cfg)
		return activationErr
	})
	d.mu.Unlock()
	require.NoError(t, err, "startup with unavailable scope")
	require.NotNil(t, blocked, "startup with unavailable scope was not rejected before activation")
	require.ErrorIs(t, activationErr, compile.ErrOpenWrtScopeTopology)
	require.Zero(t, runner.applyCalls)
	require.Empty(t, d.Status(t.Context()).DNS)
	_, _, known, scopeIngress := d.AppliedIngress()
	require.False(t, known, "blocked startup hid configured scope ingress")
	require.Equal(t, "br-work", scopeIngress)
	require.ErrorIs(t, d.Apply(t.Context(), d.Config()), compile.ErrOpenWrtScopeTopology, "Apply with unavailable scope was not rejected before activation")
	require.Zero(t, runner.applyCalls)
	require.Empty(t, d.Status(t.Context()).DNS)
}

func TestScopeStartupRetriesOrphanCleanupBeforeManagementReadiness(t *testing.T) {
	cfg := quietConfig(t)
	cfg.Intercept.Mode = model.InterceptTProxy
	runner := &scopeRecoveryRunner{scopePresent: true, removeFailures: 2}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	d.opt.NativeOpenWrt = true
	d.readNDMS = nil
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		return kmods.TProxyReadiness{State: kmods.TProxyUnavailable}
	}
	signals := 0
	d.opt.OnStartupBlocked = func() {
		assert.False(t, runner.scopePresent, "signaled management-only startup before the orphan table was removed")
		signals++
	}
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "startup did not park without claiming cleanup")
	require.NotNil(t, blocked)
	require.True(t, runner.scopePresent)
	require.Zero(t, signals)
	require.Equal(t, 1, runner.removeAttempts)
	savedCfg := d.Config()
	require.NotNil(t, savedCfg, "management configuration was unavailable during cleanup")
	require.Equal(t, model.InterceptTProxy, savedCfg.Intercept.Mode)
	select {
	case trigger := <-d.firewallWake:
		d.checkFirewallEvent(t.Context(), trigger)
	default:
		require.FailNow(t, "startup did not schedule prompt cleanup after the transient failure")
	}
	require.True(t, runner.scopePresent, "an unsuccessful retry reported the orphan table cleared")
	require.Zero(t, signals)
	require.Equal(t, 2, runner.removeAttempts)
	d.watch(t.Context())
	d.watch(t.Context())
	status := d.Status(t.Context())
	require.False(t, runner.scopePresent, "successful cleanup did not report management-only once")
	require.Equal(t, 1, signals)
	require.Equal(t, 3, runner.removeAttempts)
	require.False(t, status.Firewall)
	require.Empty(t, status.DNS)
	require.True(t, d.TProxyReadiness(t.Context()).StartupBlocked)
	require.Zero(t, runner.applyCalls)
}

func TestScopeTopologyGuardedByProtectedOverlap(t *testing.T) {
	d, runner, topology := scopeRecoveryDaemon(t, freeTCPPort(t), false)
	accepted := d.plan.OpenWrtScope.ExcludedSources
	ordinaryDNS := d.dns
	ordinaryCore := d.eng.Generation()
	topology.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix("10.77.0.8/32")}
	noProbe := func(context.Context, *netfilter.OpenWrtScopePlan, int) error {
		require.FailNow(t, "probed scoped TCP while a destination was protected")
		return nil
	}
	noDNS := func() error {
		require.FailNow(t, "opened scoped DNS before the scope was usable")
		return nil
	}
	for range 2 {
		_, ok := d.reconcileTopologyLocked(t.Context(), topology, noProbe, noDNS)
		require.True(t, ok, "protected overlap interrupted topology reconciliation")
		assertGuardedScopeWithOrdinaryCore(t, d, runner, topology)
	}
	require.Same(t, ordinaryDNS, d.dns, "scope guard replaced ordinary dependencies or changed accepted exclusions")
	require.True(t, d.eng.Generation() == ordinaryCore)
	require.True(t, slices.Equal(d.plan.OpenWrtScope.ExcludedSources, accepted))
	require.Contains(t, runner.restoreInput, "-d 10.77.0.8/32 -j RETURN", "ordinary firewall did not adopt the protected prefix")

	// Clearing the prefix is enough to retry recovery, even when the eligible
	// interfaces and the scoped device have not changed.
	topology.ProtectedPrefixes = nil
	probes := 0
	_, ok := d.reconcileTopologyLocked(t.Context(), topology, func(context.Context, *netfilter.OpenWrtScopePlan, int) error {
		probes++
		return syscall.EADDRINUSE
	}, noDNS)
	require.True(t, ok, "clearing overlap did not retry scoped TCP without reopening ordinary DNS")
	require.Equal(t, 1, probes)
	assertGuardedScopeWithOrdinaryCore(t, d, runner, topology)
}

func TestScopeTopologyTCPRebindFailureRestoresOrdinaryCore(t *testing.T) {
	occupied, err := net.Listen("tcp4", "0.0.0.0:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = occupied.Close() })
	d, runner, topology := scopeRecoveryDaemon(t, uint16(occupied.Addr().(*net.TCPAddr).Port), true)
	ordinaryDNS := d.dns
	oldCore := d.eng.Generation()
	probe := func(ctx context.Context, scope *netfilter.OpenWrtScopePlan, _ int) error {
		var sockets net.ListenConfig
		ln, err := sockets.Listen(ctx, "tcp4", netip.AddrPortFrom(netip.IPv4Unspecified(), scope.TCPPort).String())
		if err != nil {
			return err
		}
		return ln.Close()
	}
	noDNS := func() error {
		require.FailNow(t, "a known scoped TCP conflict must not open scoped DNS")
		return nil
	}
	for range 2 {
		_, ok := d.reconcileTopologyLocked(t.Context(), topology, probe, noDNS)
		require.True(t, ok, "known scoped TCP conflict interrupted the ordinary core")
		require.True(t, d.eng.Generation() == oldCore)
	}

	// Let the probe succeed, then take the port before the replacement core
	// attempts to bind. Its start fails after stopping the ordinary instance.
	addr := occupied.Addr().String()
	require.NoError(t, occupied.Close())
	var raced net.Listener
	startDNS := func() error {
		d.dnsScoped = startScopeRecoveryDNS(t, d)
		raced, err = net.Listen("tcp4", addr)
		if err == nil {
			t.Cleanup(func() { _ = raced.Close() })
		}
		return err
	}
	_, ok := d.reconcileTopologyLocked(t.Context(), topology, probe, startDNS)
	require.True(t, ok, "failed scoped core start did not restore the ordinary plan")
	require.NotNil(t, raced)
	assertGuardedScopeWithOrdinaryCore(t, d, runner, topology)
	restoredCore := d.eng.Generation()
	require.True(t, restoredCore != oldCore, "bind race did not replace the stopped core while preserving ordinary DNS")
	require.Same(t, ordinaryDNS, d.dns)
	_, ok = d.reconcileTopologyLocked(t.Context(), topology, probe, noDNS)
	require.True(t, ok, "watchdog restarted the restored ordinary core while the port was still held")
	require.True(t, d.eng.Generation() == restoredCore)
}
