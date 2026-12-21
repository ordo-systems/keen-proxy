package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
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

func TestDetachedScopeGuardRecovery(t *testing.T) {
	missing := errors.New("synthetic scope table missing")
	rejected := errors.New("synthetic guard replacement rejected")
	interrupted := errors.New("synthetic daemon shutdown")
	for _, tt := range []struct {
		name        string
		pending     bool
		incomplete  bool
		inspectErr  error
		replaceErr  error
		cancel      bool
		wantReady   bool
		wantActions []string
	}{
		{name: "healthy guard is left alone", wantReady: true, wantActions: []string{"inspect"}},
		{name: "incomplete guard is restored without reactivating ingress", pending: true, incomplete: true, wantReady: true, wantActions: []string{"inspect", "replace"}},
		{name: "missing guard is restored without reactivating ingress", pending: true, inspectErr: missing, wantReady: true, wantActions: []string{"inspect", "replace"}},
		{name: "first repair failure leaves the plan detached", inspectErr: missing, replaceErr: rejected, wantActions: []string{"inspect", "replace"}},
		{name: "retry failure preserves the pending plan", pending: true, inspectErr: missing, replaceErr: rejected, wantActions: []string{"inspect", "replace"}},
		{name: "cancellation during inspection reaches replacement", pending: true, inspectErr: context.Canceled, cancel: true, wantActions: []string{"inspect", "replace"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := detachedScopeGuardFixture(t)
			d.planPending = tt.pending
			dump := detachedScopeGuardDump
			if tt.incomplete {
				dump = detachedScopeGuardIncompleteDump
			}
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			start := time.Now()
			var actions []string
			var inspection, replacement context.Context
			var inspectDeadline time.Time
			d.opt.Firewall.Run = firewallPlanRunner{
				capture: func(cmdCtx context.Context, name string, args ...string) ([]byte, error) {
					actions = append(actions, "inspect")
					assert.Equal(t, "nft", name, "scope inspection command")
					assert.Equal(t, []string{"-j", "list", "table", "ip", "keenproxy_scope"}, args, "scope inspection args")
					inspection = cmdCtx
					deadline, ok := cmdCtx.Deadline()
					assert.True(t, ok, "scope inspection is not bounded by the detach budget")
					assert.False(t, deadline.After(time.Now().Add(time.Second)), "scope inspection deadline %v exceeds detach budget", deadline)
					assert.True(t, deadline.After(start), "scope inspection deadline %v not after start %v", deadline, start)
					inspectDeadline = deadline
					if tt.cancel {
						cancel(interrupted)
					}
					return []byte(dump), tt.inspectErr
				},
				run: func(cmdCtx context.Context, input, name string, args ...string) error {
					actions = append(actions, "replace")
					replacement = cmdCtx
					deadline, ok := cmdCtx.Deadline()
					assert.True(t, ok && deadline.Equal(inspectDeadline), "replacement did not share the inspection's detach budget: %v, inspection %v", deadline, inspectDeadline)
					assert.Equal(t, "nft", name, "guard-only replacement command")
					assert.Equal(t, []string{"-f", "-"}, args, "guard-only replacement args")
					assert.Contains(t, input, "table ip keenproxy_scope {", "expected a guard-only replacement for the installed scope")
					assert.NotContains(t, input, "candidate", "expected a guard-only replacement for the installed scope")
					assert.NotContains(t, input, "tproxy to", "expected a guard-only replacement for the installed scope")
					assert.NotContains(t, input, "dnat to", "expected a guard-only replacement for the installed scope")
					for _, rule := range []string{
						`iifname "previous" meta l4proto { tcp, udp } th dport 53 drop`,
						`iifname "previous" ip daddr { 10.77.0.80/32 } tcp dport != 53 fib daddr type unicast drop`,
						`ip daddr 192.0.2.5 meta l4proto { tcp, udp } th dport 15354 drop`,
						`iifname "previous" fib daddr type local tcp dport 18082 drop`,
					} {
						assert.Contains(t, input, rule, "replacement does not fence %q", rule)
					}
					if tt.cancel {
						assert.ErrorIs(t, context.Cause(cmdCtx), interrupted, "replacement did not observe parent cancellation")
						return cmdCtx.Err()
					}
					return tt.replaceErr
				},
			}

			ready := d.ensureDetachedScopeGuard(ctx)
			assert.Equal(t, tt.wantReady, ready, "guard ready")
			assert.Equal(t, tt.wantActions, actions, "guard actions")
			for _, cmdCtx := range []context.Context{inspection, replacement} {
				if cmdCtx != nil {
					assert.Same(t, context.Canceled, cmdCtx.Err(), "guard operation left its context live")
				}
			}
			assertDetachedScopeGuardState(t, d, tt.pending)
		})
	}
}

func TestDetachedScopeGuardExemptions(t *testing.T) {
	for _, mode := range []string{"ordinary interception still installed", "native nftables", "no previously installed scope"} {
		t.Run(mode, func(t *testing.T) {
			d := detachedScopeGuardFixture(t)
			switch mode {
			case "ordinary interception still installed":
				d.planOn = true
			case "native nftables":
				d.plan.Backend = model.FirewallBackendNFTables
			case "no previously installed scope":
				d.installedScope = netfilter.Plan{}
			}
			unexpected := errors.New("unexpected detached guard command")
			d.opt.Firewall.Run = firewallPlanRunner{
				capture: func(_ context.Context, name string, args ...string) ([]byte, error) {
					assert.Failf(t, "exempt plan inspected the scope", "%s %v", name, args)
					return nil, unexpected
				},
				run: func(_ context.Context, _ string, name string, args ...string) error {
					assert.Failf(t, "exempt plan wrote to the scope", "%s %v", name, args)
					return unexpected
				},
			}
			assert.True(t, d.ensureDetachedScopeGuard(t.Context()), "exempt plan was blocked waiting for a detached scope guard")
		})
	}
}

func TestDetachedScopeGuardPendingInstall(t *testing.T) {
	rejected := errors.New("synthetic candidate guard rejected")
	for _, tt := range []struct {
		name    string
		pending bool
	}{{"first attempt enters pending", false}, {"retry stays pending", true}} {
		t.Run(tt.name, func(t *testing.T) {
			d := detachedScopeGuardFixture(t)
			d.planPending = tt.pending
			d.plan.ScopeGuardOnly = true
			calls := 0
			d.opt.Firewall.Run = firewallPlanRunner{run: func(_ context.Context, input, name string, args ...string) error {
				calls++
				assert.Equal(t, "nft", name, "candidate guard command")
				assert.Equal(t, []string{"-f", "-"}, args, "candidate guard args")
				assert.Contains(t, input, `iifname "candidate"`, "candidate guard input")
				assert.True(t, d.scopeMayExist, "candidate scope must be owned before the guard write")
				return rejected
			}}

			assert.ErrorIs(t, d.installFirewall(t.Context()), rejected, "install error")
			assert.Equal(t, 1, calls, "candidate guard write commands")
			assertDetachedScopeGuardState(t, d, true)
			status := d.FirewallStatus(t.Context())
			assert.Equal(t, "incomplete", status.State, "rejected install status state")
			if assert.NotNil(t, status.LastError, "rejected install status LastError") {
				assert.Equal(t, "apply_failed", *status.LastError, "rejected install status LastError")
			}
			assert.Nil(t, status.Generation, "rejected install status Generation")
		})
	}
}

// Keep the detached owned scope distinct from the uninstalled candidate so
// repairing or failing the guard cannot silently move ownership to the draft.
func detachedScopeGuardFixture(t *testing.T) *Daemon {
	t.Helper()
	d, _ := eventDaemon(t, time.Hour)
	d.planOn = false
	d.scopeMayExist = true
	d.plan.Mode, d.cfg.Intercept.Mode = model.InterceptRedirect, model.InterceptRedirect
	d.plan.FWMark = 0x100
	d.plan.OpenWrtScope = &netfilter.OpenWrtScopePlan{
		Ingress: "candidate", DNSListen: netip.MustParseAddrPort("192.0.2.6:15355"), TCPPort: 18083,
		ReplyMark: 0x2000c, Destinations: []netip.Prefix{netip.MustParsePrefix("10.77.0.81/32")},
	}
	d.cfg.OpenWrtScope = &model.OpenWrtScope{Ingress: "previous", DNSListen: "192.0.2.5:15354", TCPPort: 18082, ReplyMark: 0x2000c}
	d.installedScope = d.plan
	d.installedScope.OpenWrtScope = &netfilter.OpenWrtScopePlan{
		Ingress: "previous", DNSListen: netip.MustParseAddrPort("192.0.2.5:15354"), TCPPort: 18082,
		ReplyMark: 0x2000c, Destinations: []netip.Prefix{netip.MustParsePrefix("10.77.0.80/32")},
	}
	return d
}

func assertDetachedScopeGuardState(t *testing.T, d *Daemon, wantPending bool) {
	t.Helper()
	scope := d.installedScope.OpenWrtScope
	assert.True(t, d.scopeMayExist, "guard operation changed scope ownership")
	if assert.NotNil(t, scope, "installed scope") {
		assert.Equal(t, "previous", scope.Ingress, "installed scope ingress")
	}
	if assert.NotNil(t, d.plan.OpenWrtScope, "candidate scope") {
		assert.Equal(t, "candidate", d.plan.OpenWrtScope.Ingress, "candidate scope ingress")
	}
	assert.Equal(t, wantPending, d.planPending, "planPending")
	assert.False(t, d.planOn, "planOn")
	assert.False(t, d.planDetachPending, "planDetachPending")
	assert.False(t, d.ingressInstalled, "ingressInstalled")
	status := d.Status(t.Context())
	assert.False(t, status.Firewall, "status.Firewall")
	assert.Equal(t, "unavailable", status.OpenWrtScope, "status.OpenWrtScope")
	assert.Equal(t, 0, status.Restored, "status.Restored")
	_, _, known, _ := d.AppliedIngress()
	assert.False(t, known, "detached guard operation published applied ingress")
}

// Both synthetic listings have the previous scope's base chains and preserve
// rule order. The incomplete listing lacks only the scoped TCP listener drop.
const detachedScopeGuardDump = detachedScopeGuardListing + `,
  {"rule":{"family":"ip","table":"keenproxy_scope","chain":"input","expr":[{"drop":null}],"comment":"keenproxy:af2a7f680fd611e35906802b84b30405c452d567b33193cf61c43499e578ca9c"}}
]}`

const detachedScopeGuardIncompleteDump = detachedScopeGuardListing + "\n]}"

// Keep comment IDs independent of the production renderer.
const detachedScopeGuardListing = `{"nftables":[
  {"table":{"family":"ip","name":"keenproxy_scope"}},
  {"chain":{"family":"ip","table":"keenproxy_scope","name":"ingress","type":"filter","hook":"prerouting","prio":-300,"policy":"accept"}},
  {"chain":{"family":"ip","table":"keenproxy_scope","name":"input","type":"filter","hook":"input","prio":-5,"policy":"accept"}},
  {"rule":{"family":"ip","table":"keenproxy_scope","chain":"ingress","expr":[{"drop":null}],"comment":"keenproxy:a66757d270c3ec7ce93a7feeeddf17201f7828141e8b00ad57c629db8eb6ada6"}},
  {"rule":{"family":"ip","table":"keenproxy_scope","chain":"ingress","expr":[{"drop":null}],"comment":"keenproxy:e495b80f2fe567eb512d887884ad9e8b858b369ef124eb2b77374fcf04501b29"}},
  {"rule":{"family":"ip","table":"keenproxy_scope","chain":"input","expr":[{"drop":null}],"comment":"keenproxy:fe508b13d1fe3101d2d8f68eadc46a97b2a9e55e775aaef18655c1662d1efe7e"}}`

type scopeRefreshRunnerFunc func(context.Context, string, string, ...string) error

func (f scopeRefreshRunnerFunc) Run(ctx context.Context, input, name string, args ...string) error {
	return f(ctx, input, name, args...)
}

func TestScopeRefreshTransitions(t *testing.T) {
	const (
		keep = compile.ScopeGuardKeepTCP
		drop = compile.ScopeGuardDropTCP

		overlapWarning = "OpenWrt scope overlaps protected destination"
		tcpWarning     = "OpenWrt scoped TCP bind preflight"
		dnsWarning     = "rebind OpenWrt scoped DNS"
		noDNS          = ""
		oldDNS         = "old"
		newDNS         = "new"
	)
	stepErr := errors.New("synthetic scope refresh failure")
	tests := []struct {
		name                             string
		noConfig, noInstalled            bool
		guarded, listening, carrier, wan bool
		overlap, protectedChanged        bool
		bound, previous, next            int
		fail, cancel                     string
		want                             scopeRefresh
		wantErr                          error
		wantCalls, wantDNS, wantWarning  string
	}{
		{name: "disabled configuration", noConfig: true, carrier: true, listening: true, wantDNS: oldDNS},
		{name: "missing installed scope", noInstalled: true, carrier: true, listening: true, wantDNS: oldDNS},
		{name: "steady active", listening: true, bound: 7, previous: 7, next: 7, wantDNS: oldDNS},
		{name: "carrier conflict on same binding", carrier: true, listening: true, bound: 7, previous: 7, next: 7,
			want: scopeRefresh{guard: drop}, wantCalls: "guard"},
		{name: "scope ingress became WAN without listener", wan: true, bound: 7, previous: 7, next: 7,
			want: scopeRefresh{guard: drop}, wantCalls: "guard"},
		{name: "address loss keeps bound TCP", listening: true, bound: 7, previous: 7,
			want: scopeRefresh{guard: keep}, wantCalls: "guard"},
		{name: "address loss without bound TCP", guarded: true, previous: 7,
			want: scopeRefresh{guard: drop}},
		{name: "guarded address loss retires leftover DNS", guarded: true, listening: true, bound: 7, previous: 7,
			want: scopeRefresh{guard: keep}, wantCalls: "guard"},
		{name: "new overlap drops bound TCP", overlap: true, protectedChanged: true, listening: true, bound: 7, previous: 7, next: 7,
			want: scopeRefresh{guard: drop}, wantCalls: "guard", wantWarning: overlapWarning},
		{name: "overlap reported even on carrier conflict", carrier: true, overlap: true, protectedChanged: true, next: 7,
			want: scopeRefresh{guard: drop}, wantCalls: "guard", wantWarning: overlapWarning},
		{name: "unchanged overlap blocks guarded unbound recovery", guarded: true, overlap: true, previous: 7, next: 7,
			want: scopeRefresh{guard: drop}},
		{name: "unchanged overlap not reconsidered for guarded bound recovery", guarded: true, overlap: true, bound: 7, previous: 7, next: 7,
			want: scopeRefresh{dnsReopened: true}, wantCalls: "guard dns", wantDNS: newDNS},
		{name: "changed nonoverlapping prefix does not degrade", protectedChanged: true, listening: true, bound: 7, previous: 7, next: 7, wantDNS: oldDNS},
		{name: "active DNS-only retry retains bound TCP", bound: 7, previous: 7, next: 7,
			want: scopeRefresh{dnsReopened: true}, wantCalls: "guard dns", wantDNS: newDNS},
		{name: "active device change fences before probe", listening: true, bound: 7, previous: 7, next: 8,
			want: scopeRefresh{tcpRebind: true, dnsReopened: true}, wantCalls: "guard probe dns", wantDNS: newDNS},
		{name: "guarded device recovery probes before fencing", guarded: true, listening: true, previous: 7, next: 8,
			want: scopeRefresh{tcpRebind: true, dnsReopened: true}, wantCalls: "probe guard dns", wantDNS: newDNS},
		{name: "failed active fence preserves existing listener", listening: true, bound: 7, previous: 7, next: 8, fail: "guard",
			wantErr: stepErr, wantCalls: "guard", wantDNS: oldDNS},
		{name: "failed degradation fence preserves existing listener", carrier: true, listening: true, bound: 7, previous: 7, next: 7, fail: "guard",
			wantErr: stepErr, wantCalls: "guard", wantDNS: oldDNS},
		{name: "failed guarded fence preserves existing listener after probe", guarded: true, listening: true, previous: 7, next: 8, fail: "guard",
			wantErr: stepErr, wantCalls: "probe guard", wantDNS: oldDNS},
		{name: "active probe failure drops TCP and warns even on same observed index", listening: true, bound: 7, previous: 8, next: 8, fail: "probe",
			want: scopeRefresh{guard: drop}, wantCalls: "guard probe", wantWarning: tcpWarning},
		{name: "guarded retry of known unbound index suppresses probe warning", guarded: true, listening: true, previous: 8, next: 8, fail: "probe",
			want: scopeRefresh{guard: drop}, wantCalls: "probe", wantDNS: oldDNS},
		{name: "guarded probe failure for new index warns", guarded: true, previous: 7, next: 8, fail: "probe",
			want: scopeRefresh{guard: drop}, wantCalls: "probe", wantWarning: tcpWarning},
		{name: "guarded probe failure with old TCP binding warns", guarded: true, bound: 7, previous: 8, next: 8, fail: "probe",
			want: scopeRefresh{guard: drop}, wantCalls: "probe", wantWarning: tcpWarning},
		{name: "active DNS failure still keeps old TCP", listening: true, bound: 7, previous: 8, next: 8, fail: "dns",
			want: scopeRefresh{guard: keep}, wantCalls: "guard probe dns", wantWarning: dnsWarning},
		{name: "guarded same-index DNS failure without bound TCP suppresses warning", guarded: true, previous: 8, next: 8, fail: "dns",
			want: scopeRefresh{guard: drop}, wantCalls: "probe guard dns"},
		{name: "guarded new-index DNS failure warns", guarded: true, previous: 7, next: 8, fail: "dns",
			want: scopeRefresh{guard: drop}, wantCalls: "probe guard dns", wantWarning: dnsWarning},
		{name: "guarded DNS failure on retained binding suppresses warning", guarded: true, bound: 7, previous: 7, next: 7, fail: "dns",
			want: scopeRefresh{guard: keep}, wantCalls: "guard dns"},
		{name: "canceled active path stops at firewall", cancel: "before", listening: true, bound: 7, previous: 7, next: 8,
			wantErr: context.Canceled, wantCalls: "guard", wantDNS: oldDNS},
		{name: "canceled guarded path stops at probe", cancel: "before", guarded: true, listening: true, previous: 8, next: 8,
			want: scopeRefresh{guard: drop}, wantCalls: "probe", wantDNS: oldDNS},
		{name: "cancellation after guarded probe prevents DNS", cancel: "probe", guarded: true, listening: true, previous: 7, next: 8,
			wantErr: context.Canceled, wantCalls: "probe guard", wantDNS: oldDNS},
		{name: "cancellation after active probe does not skip DNS callback", cancel: "probe", listening: true, bound: 7, previous: 7, next: 8,
			want: scopeRefresh{tcpRebind: true, dnsReopened: true}, wantCalls: "guard probe dns", wantDNS: newDNS},
		{name: "canceled steady state has no side effects", cancel: "before", listening: true, bound: 7, previous: 7, next: 7, wantDNS: oldDNS},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.cancel == "before" {
				cancel()
			}
			var logs bytes.Buffer
			scope := &netfilter.OpenWrtScopePlan{
				Ingress: "br-work", DNSListen: netip.MustParseAddrPort("192.0.2.5:15354"),
				Destinations:    []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")},
				ExcludedSources: []netip.Prefix{netip.MustParsePrefix("192.0.2.9/32")},
				TCPPort:         15000, ReplyMark: 12,
			}
			d := &Daemon{
				cfg: &model.Config{OpenWrtScope: &model.OpenWrtScope{Ingress: scope.Ingress}},
				interceptionRuntime: interceptionRuntime{
					installedScope:    netfilter.Plan{OpenWrtScope: scope, FWMark: 1},
					plan:              netfilter.Plan{ScopeGuardOnly: tt.guarded},
					topology:          topology.Topology{ScopeIfIndex: tt.previous},
					scopeBoundIfIndex: tt.bound,
				},
				log: slog.New(slog.NewTextHandler(&logs, nil)),
			}
			if tt.noConfig {
				d.cfg.OpenWrtScope = nil
			}
			if tt.noInstalled {
				d.installedScope.OpenWrtScope = nil
			}
			ordinary := dnsfront.New(dnsfront.Config{})
			d.dns = ordinary
			t.Cleanup(func() { _ = ordinary.Close() })
			if tt.listening {
				d.dnsScoped, d.dnsScopeResolver = newScopeRefreshDNS(t), dnsfront.New(dnsfront.Config{})
			}
			defer d.closeScopedDNSLocked()
			oldListener, oldResolver := d.dnsScoped, d.dnsScopeResolver
			previousPlan, installed, previousTopology := d.plan, d.installedScope.OpenWrtScope, d.topology
			wantScope := *scope
			wantScope.Destinations = slices.Clone(scope.Destinations)
			wantScope.ExcludedSources = slices.Clone(scope.ExcludedSources)
			topology := topology.Topology{
				ScopeIfIndex: tt.next, ScopeCarrierConflict: tt.carrier,
			}
			if tt.wan {
				topology.ProtectedInterfaces = map[string]string{"br-work": "provider"}
			}
			if tt.overlap {
				topology.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix("10.77.0.8/32")}
			} else if tt.protectedChanged {
				topology.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix("10.78.0.8/32")}
			}
			var calls []string
			checkPair := func(listener, resolver *dnsfront.Server) {
				t.Helper()
				if listener == nil {
					require.Nil(t, d.dnsScoped, "scoped DNS changed at the wrong step (calls: %v)", calls)
				} else {
					require.Same(t, listener, d.dnsScoped, "scoped DNS changed at the wrong step (calls: %v)", calls)
				}
				if resolver == nil {
					require.Nil(t, d.dnsScopeResolver, "scoped resolver changed at the wrong step (calls: %v)", calls)
				} else {
					require.Same(t, resolver, d.dnsScopeResolver, "scoped resolver changed at the wrong step (calls: %v)", calls)
				}
			}
			step := func(name string) error {
				calls = append(calls, name)
				if err := ctx.Err(); err != nil {
					return err
				}
				if tt.cancel == name {
					cancel()
				}
				if tt.fail == name {
					return stepErr
				}
				return nil
			}
			d.opt.Firewall = &netfilter.Firewall{Run: scopeRefreshRunnerFunc(func(c context.Context, input, name string, args ...string) error {
				require.True(t, c == ctx, "firewall transaction used wrong context")
				require.Equal(t, "nft", name)
				require.Equal(t, []string{"-f", "-"}, args)
				require.Contains(t, input, "table ip keenproxy_scope {")
				require.Contains(t, input, `iifname "br-work"`)
				require.Contains(t, input, "10.77.0.0/24")
				require.Contains(t, input, " drop")
				require.NotContains(t, input, " tproxy ")
				require.NotContains(t, input, " dnat ")
				checkPair(oldListener, oldResolver)
				return step("guard")
			})}
			probe := func(c context.Context, s *netfilter.OpenWrtScopePlan, ifIndex int) error {
				require.True(t, c == ctx, "probe used wrong context")
				require.Same(t, scope, s, "probe used wrong installed scope")
				require.Equal(t, tt.next, ifIndex, "probe used wrong target index")
				if tt.guarded {
					checkPair(oldListener, oldResolver)
				} else {
					checkPair(nil, nil)
				}
				return step("probe")
			}
			var replacement, replacementResolver *dnsfront.Server
			start := func() error {
				checkPair(nil, nil)
				// This callback has no context argument; cancellation only affects
				// the firewall and probe steps in this fixture.
				calls = append(calls, "dns")
				if tt.fail == "dns" {
					return stepErr
				}
				replacement, replacementResolver = newScopeRefreshDNS(t), dnsfront.New(dnsfront.Config{})
				d.dnsScoped, d.dnsScopeResolver = replacement, replacementResolver
				return nil
			}

			d.mu.Lock()
			defer d.mu.Unlock()
			got, err := d.prepareScopeRefreshLocked(ctx, topology, tt.protectedChanged, probe, start)
			assert.Equal(t, tt.want, got)
			assert.ErrorIs(t, err, tt.wantErr)
			assert.Equal(t, tt.wantCalls, strings.Join(calls, " "), "refresh effects")
			assert.Same(t, ordinary, d.dns, "prepare modified ordinary DNS")
			assert.Equal(t, tt.bound, d.scopeBoundIfIndex, "prepare modified bound scope index")
			assert.Equal(t, previousTopology.ScopeIfIndex, d.topology.ScopeIfIndex, "prepare modified topology scope index")
			assert.Equal(t, previousPlan.ScopeGuardOnly, d.plan.ScopeGuardOnly, "prepare modified plan guard flag")
			gotScope := d.installedScope.OpenWrtScope
			if installed == nil {
				assert.Nil(t, gotScope, "prepare replaced the installed OpenWrt scope")
			} else if assert.Same(t, installed, gotScope, "prepare replaced the installed OpenWrt scope") {
				assert.Equal(t, wantScope, *gotScope, "prepare changed installed OpenWrt scope")
			}
			switch tt.wantDNS {
			case oldDNS:
				checkPair(oldListener, oldResolver)
			case newDNS:
				require.NotNil(t, replacement, "replacement DNS never started")
				checkPair(replacement, replacementResolver)
			case noDNS:
				checkPair(nil, nil)
			}
			if oldListener != nil && oldListener != d.dnsScoped {
				// Close joins one shutdown result per started transport. An
				// already stopped miekg/dns server returns *dns.Error; a
				// still-running one shuts down now and contributes no error.
				err := oldListener.Close()
				var stopped int
				if shutdowns, ok := err.(interface{ Unwrap() []error }); ok {
					for _, shutdown := range shutdowns.Unwrap() {
						require.IsType(t, (*dns.Error)(nil), shutdown, "unexpected retired scoped DNS shutdown error: %v", shutdown)
						stopped++
					}
				}
				require.Equal(t, 2, stopped, "retired scoped DNS still had an active transport (repeat close: %v)", err)
			}
			if tt.wantWarning == "" {
				assert.Empty(t, logs.String(), "unexpected refresh warning")
			} else {
				assert.Equal(t, 1, strings.Count(logs.String(), "level=WARN"), "warnings = %s; want one %q warning", &logs, tt.wantWarning)
				assert.Contains(t, logs.String(), tt.wantWarning, "warnings = %s; want one %q warning", &logs, tt.wantWarning)
			}
		})
	}
}

func newScopeRefreshDNS(t *testing.T) *dnsfront.Server {
	t.Helper()
	server := dnsfront.New(dnsfront.Config{Listen: "127.0.0.1:0"})
	require.NoError(t, server.Start())
	t.Cleanup(func() { _ = server.Close() })
	return server
}
