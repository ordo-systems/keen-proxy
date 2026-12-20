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
	if err != nil {
		t.Fatal(err)
	}
	d.installedScope = active.Plan
	ordinary, err := d.compileRuntimeConfigLocked(d.cfg, topology, ndmsRouting{}, compile.ScopeGuardDropTCP)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.publishCompiledLocked(ordinary); err != nil {
		t.Fatal(err)
	}
	if _, err := d.applyCoreLocked(t.Context(), ordinary.SingBox); err != nil {
		t.Fatal(err)
	}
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
	if err := d.installFirewall(t.Context()); err != nil {
		t.Fatal(err)
	}
	return d, runner, topology
}

func startScopeRecoveryDNS(t *testing.T, d *Daemon) *dnsfront.Server {
	t.Helper()
	server := dnsfront.New(d.dnsListenerConfig())
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	return server
}

func assertGuardedScopeWithOrdinaryCore(t *testing.T, d *Daemon, runner *scopeRecoveryRunner, topology topology.Topology) {
	t.Helper()
	if !d.planOn || d.planPending || d.dependenciesPending || !d.plan.ScopeGuardOnly ||
		d.dnsScoped != nil || d.scopeBoundIfIndex != 0 || runner.detaches != 0 ||
		!slices.Equal(d.plan.Interfaces, topology.Ingress.Interfaces) ||
		!slices.Equal(d.plan.ProtectedPrefixes, topology.ProtectedPrefixes) {
		t.Fatalf("ordinary plan was not kept during scope degradation: %+v; detaches=%d, pending=%t, scoped DNS=%v", d.plan, runner.detaches, d.planPending, d.dnsScoped != nil)
	}
	if _, _, ok := d.eng.Outbound("direct"); !ok || d.dns == nil || d.dnsResumeAfterFirewall {
		t.Fatal("ordinary core or DNS was not restored")
	}
	if !strings.Contains(runner.nft, " drop") || strings.Contains(runner.nft, " tproxy to ") || strings.Contains(runner.nft, " dnat to ") {
		t.Fatalf("scope firewall is not guarded:\n%s", runner.nft)
	}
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
		t.Fatal("attempted to rebind scoped TCP while its DNS address was unavailable")
		return nil
	}
	noDNS := func() error {
		t.Fatal("attempted to bind unavailable scoped DNS")
		return nil
	}
	if _, ok := d.reconcileTopologyLocked(t.Context(), topology, noProbe, noDNS); !ok {
		t.Fatal("losing only the scoped DNS address interrupted reconciliation")
	}
	if !d.plan.ScopeGuardOnly || d.dnsScoped != nil ||
		!strings.Contains(runner.nft, " drop") || strings.Contains(runner.nft, " dnat to ") {
		t.Fatalf("scope was not fenced after losing its DNS address:\n%s", runner.nft)
	}
	if d.eng.Generation() != core || d.dns != ordinaryDNS || runner.detaches != 0 ||
		!strings.Contains(runner.restoreInput, "-A KEENPROXY_TCP -i br-work -s 192.168.7.0/24 -p tcp -j REDIRECT") {
		t.Fatalf("ordinary interception was disrupted by losing only the DNS address:\n%s", runner.restoreInput)
	}
}

func TestScopeTopologyCarrierConflictDropsScopedTCPAndRetriesOnReturn(t *testing.T) {
	d, runner, eligible := scopeRecoveryDaemon(t, freeTCPPort(t), false)
	core, ordinaryDNS := d.eng.Generation(), d.dns
	conflict := eligible
	conflict.ScopeIfIndex = 0
	conflict.ScopeCarrierConflict = true
	conflict.ScopeUnavailable = "scoped outbound interface is configured as WAN by alternate name"
	noProbe := func(context.Context, *netfilter.OpenWrtScopePlan, int) error {
		t.Fatal("attempted to rebind scoped TCP while its carrier was excluded")
		return nil
	}
	noDNS := func() error {
		t.Fatal("attempted to bind scoped DNS before the scope was usable")
		return nil
	}
	if _, ok := d.reconcileTopologyLocked(t.Context(), conflict, noProbe, noDNS); !ok {
		t.Fatal("carrier conflict interrupted ordinary reconciliation")
	}
	assertGuardedScopeWithOrdinaryCore(t, d, runner, eligible)
	// The fixture starts with an ordinary-only core. Keeping scoped TCP would
	// attempt an unnecessary core restart (and a bind to the synthetic device).
	if d.eng.Generation() != core || d.dns != ordinaryDNS {
		t.Fatal("the carrier conflict attempted to start a scoped inlet")
	}
	if !strings.Contains(runner.restoreInput, "-A KEENPROXY_TCP -i br-work -s 192.168.7.0/24 -p tcp -j REDIRECT") {
		t.Fatal("ordinary interception on the scope ingress was lost")
	}

	probes := 0
	if _, ok := d.reconcileTopologyLocked(t.Context(), eligible, func(_ context.Context, _ *netfilter.OpenWrtScopePlan, index int) error {
		probes++
		if index != eligible.ScopeIfIndex {
			t.Errorf("scoped TCP retried on index %d, want %d", index, eligible.ScopeIfIndex)
		}
		return syscall.EADDRINUSE
	}, noDNS); !ok || probes != 1 {
		t.Fatalf("cleared carrier conflict did not allow a new bind attempt: ok=%t probes=%d", ok, probes)
	}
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
		t.Fatal("attempted to rebind scoped TCP on protected ingress")
		return nil
	}
	noDNS := func() error {
		t.Fatal("attempted to bind scoped DNS before the scope was usable")
		return nil
	}
	if _, ok := d.reconcileTopologyLocked(t.Context(), topo, noProbe, noDNS); !ok {
		t.Fatal("protected ingress interrupted ordinary reconciliation")
	}
	assertGuardedScopeWithOrdinaryCore(t, d, runner, topo)
	_, applied, ok, scopeIngress := d.AppliedIngress()
	if !ok || !slices.Equal(applied.Interfaces, []string{"br-home"}) || applied.Reason("br-work") == "" ||
		scopeIngress != "br-work" {
		t.Fatalf("unexpected applied ingress for protected scope: %+v (known=%t, scope=%q)", applied, ok, scopeIngress)
	}

	topo.ScopeIfIndex = ifIndex
	topo.ProtectedInterfaces = nil
	topo.Ingress = topology.IngressSelection{Interfaces: []string{"br-home", "br-work"}}
	probes := 0
	if _, ok := d.reconcileTopologyLocked(t.Context(), topo, func(_ context.Context, _ *netfilter.OpenWrtScopePlan, index int) error {
		probes++
		if index != ifIndex {
			t.Errorf("scoped TCP retried on index %d, want %d", index, ifIndex)
		}
		return syscall.EADDRINUSE
	}, noDNS); !ok || probes != 1 {
		t.Fatalf("eligible scope did not retry TCP binding: ok=%t probes=%d", ok, probes)
	}
	assertGuardedScopeWithOrdinaryCore(t, d, runner, topo)
	if !strings.Contains(runner.restoreInput, "-A KEENPROXY_TCP -i br-work -s 192.168.7.0/24 -p tcp -j REDIRECT") {
		t.Fatal("ordinary interception did not return on the now-eligible scope ingress")
	}
}

func TestScopeApplyRebindGuardsBeforePublicationWithoutDetachingJumps(t *testing.T) {
	d, runner, topology := scopeRecoveryDaemon(t, freeTCPPort(t), false)
	topology.ScopeIfIndex++
	// Stop at the publication boundary, before opening new platform-specific sockets.
	// Incoming traffic at that boundary must still hit the old ordinary entry jumps.
	d.opt.RuleSetDir = d.opt.ARPPath
	if err := os.WriteFile(d.opt.RuleSetDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	err := d.applyProtectedLocked(t.Context(), d.cfg, topology, ndmsRouting{}, true)
	var pathErr *os.PathError
	if !errors.As(err, &pathErr) || pathErr.Path != d.opt.RuleSetDir {
		t.Fatalf("Apply did not reach publication: %v", err)
	}
	if runner.detaches != 0 || runner.missing {
		t.Fatalf("Apply detached ordinary entry jumps before publishing: detaches=%d", runner.detaches)
	}
	if !strings.Contains(runner.nft, " drop") || strings.Contains(runner.nft, " dnat to ") {
		t.Fatalf("Apply did not fence the old scope before rebinding:\n%s", runner.nft)
	}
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
	if err != nil || blocked == nil || !errors.Is(activationErr, compile.ErrOpenWrtScopeTopology) ||
		runner.applyCalls != 0 || d.Status(t.Context()).DNS != "" {
		t.Fatalf("startup with unavailable scope was not rejected before activation: blocked=%t err=%v activation=%v",
			blocked != nil, err, activationErr)
	}
	if _, _, known, scopeIngress := d.AppliedIngress(); known || scopeIngress != "br-work" {
		t.Fatalf("blocked startup hid configured scope ingress: known=%t scope=%q", known, scopeIngress)
	}
	if err := d.Apply(t.Context(), d.Config()); !errors.Is(err, compile.ErrOpenWrtScopeTopology) ||
		runner.applyCalls != 0 || d.Status(t.Context()).DNS != "" {
		t.Fatalf("Apply with unavailable scope was not rejected before activation: %v", err)
	}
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
		if runner.scopePresent {
			t.Error("signaled management-only startup before the orphan table was removed")
		}
		signals++
	}
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked == nil || !runner.scopePresent || signals != 0 || runner.removeAttempts != 1 {
		t.Fatalf("startup did not park without claiming cleanup: blocked=%t orphan=%t signals=%d attempts=%d err=%v",
			blocked != nil, runner.scopePresent, signals, runner.removeAttempts, err)
	}
	if cfg := d.Config(); cfg == nil || cfg.Intercept.Mode != model.InterceptTProxy {
		t.Fatal("management configuration was unavailable during cleanup")
	}
	select {
	case trigger := <-d.firewallWake:
		d.checkFirewallEvent(t.Context(), trigger)
	default:
		t.Fatal("startup did not schedule prompt cleanup after the transient failure")
	}
	if !runner.scopePresent || signals != 0 || runner.removeAttempts != 2 {
		t.Fatal("an unsuccessful retry reported the orphan table cleared")
	}
	d.watch(t.Context())
	d.watch(t.Context())
	status := d.Status(t.Context())
	if runner.scopePresent || signals != 1 || runner.removeAttempts != 3 || status.Firewall || status.DNS != "" ||
		!d.TProxyReadiness(t.Context()).StartupBlocked || runner.applyCalls != 0 {
		t.Fatalf("successful cleanup did not report management-only once: orphan=%t signals=%d attempts=%d status=%+v",
			runner.scopePresent, signals, runner.removeAttempts, status)
	}
}

func TestScopeTopologyGuardedByProtectedOverlap(t *testing.T) {
	d, runner, topology := scopeRecoveryDaemon(t, freeTCPPort(t), false)
	accepted := d.plan.OpenWrtScope.ExcludedSources
	ordinaryDNS := d.dns
	ordinaryCore := d.eng.Generation()
	topology.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix("10.77.0.8/32")}
	noProbe := func(context.Context, *netfilter.OpenWrtScopePlan, int) error {
		t.Fatal("probed scoped TCP while a destination was protected")
		return nil
	}
	noDNS := func() error {
		t.Fatal("opened scoped DNS before the scope was usable")
		return nil
	}
	for range 2 {
		if _, ok := d.reconcileTopologyLocked(t.Context(), topology, noProbe, noDNS); !ok {
			t.Fatal("protected overlap interrupted topology reconciliation")
		}
		assertGuardedScopeWithOrdinaryCore(t, d, runner, topology)
	}
	if d.dns != ordinaryDNS || d.eng.Generation() != ordinaryCore ||
		!slices.Equal(d.plan.OpenWrtScope.ExcludedSources, accepted) {
		t.Fatal("scope guard replaced ordinary dependencies or changed accepted exclusions")
	}
	if !strings.Contains(runner.restoreInput, "-d 10.77.0.8/32 -j RETURN") {
		t.Fatal("ordinary firewall did not adopt the protected prefix")
	}

	// Clearing the prefix is enough to retry recovery, even when the eligible
	// interfaces and the scoped device have not changed.
	topology.ProtectedPrefixes = nil
	probes := 0
	if _, ok := d.reconcileTopologyLocked(t.Context(), topology, func(context.Context, *netfilter.OpenWrtScopePlan, int) error {
		probes++
		return syscall.EADDRINUSE
	}, noDNS); !ok || probes != 1 {
		t.Fatalf("clearing overlap did not retry scoped TCP without reopening ordinary DNS: ok=%t probes=%d", ok, probes)
	}
	assertGuardedScopeWithOrdinaryCore(t, d, runner, topology)
}

func TestScopeTopologyTCPRebindFailureRestoresOrdinaryCore(t *testing.T) {
	occupied, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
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
		t.Fatal("a known scoped TCP conflict must not open scoped DNS")
		return nil
	}
	for range 2 {
		if _, ok := d.reconcileTopologyLocked(t.Context(), topology, probe, noDNS); !ok || d.eng.Generation() != oldCore {
			t.Fatal("known scoped TCP conflict interrupted the ordinary core")
		}
	}

	// Let the probe succeed, then take the port before the replacement core
	// attempts to bind. Its start fails after stopping the ordinary instance.
	addr := occupied.Addr().String()
	if err := occupied.Close(); err != nil {
		t.Fatal(err)
	}
	var raced net.Listener
	startDNS := func() error {
		d.dnsScoped = startScopeRecoveryDNS(t, d)
		raced, err = net.Listen("tcp4", addr)
		if err == nil {
			t.Cleanup(func() { _ = raced.Close() })
		}
		return err
	}
	if _, ok := d.reconcileTopologyLocked(t.Context(), topology, probe, startDNS); !ok || raced == nil {
		t.Fatal("failed scoped core start did not restore the ordinary plan")
	}
	assertGuardedScopeWithOrdinaryCore(t, d, runner, topology)
	restoredCore := d.eng.Generation()
	if restoredCore == oldCore || d.dns != ordinaryDNS {
		t.Fatal("bind race did not replace the stopped core while preserving ordinary DNS")
	}
	if _, ok := d.reconcileTopologyLocked(t.Context(), topology, probe, noDNS); !ok || d.eng.Generation() != restoredCore {
		t.Fatal("watchdog restarted the restored ordinary core while the port was still held")
	}
}
