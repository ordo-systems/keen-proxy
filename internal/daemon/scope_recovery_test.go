package daemon

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

type scopeRecoveryRunner struct {
	watchdogRunner
	nft      string
	detaches int
}

func (r *scopeRecoveryRunner) Run(ctx context.Context, input, name string, args ...string) error {
	if name == "nft" {
		if input != "" {
			r.nft = input
		}
		return ctx.Err()
	}
	if name == "iptables" && len(args) > 3 && args[3] == "-D" {
		r.detaches++
	}
	return r.watchdogRunner.Run(ctx, input, name, args...)
}

func scopeRecoveryDaemon(t *testing.T, tcpPort uint16, guarded bool) (*Daemon, *scopeRecoveryRunner, netfilter.Topology) {
	t.Helper()
	runner := &scopeRecoveryRunner{}
	d := newMemoryDaemon(t, "", runner)
	t.Cleanup(d.shutdown)
	d.cfg = quietConfig(t)
	d.cfg.LAN.Interface, d.cfg.LAN.AdditionalInterfaces = "br-home", []string{"br-work"}
	d.cfg.OpenWrtScope = &model.OpenWrtScope{
		Ingress: "br-work", Group: "Work", DNSListen: "192.168.7.5:15354",
		DNSUpstream: "udp://10.77.0.53", TCPPort: tcpPort, ReplyMark: 12,
	}
	d.cfg.Groups = []model.Group{{Name: "Work", Target: "work-vpn", Entries: []string{"work.example", "10.77.0.0/24"}}}
	d.cfg.Connections = []model.Connection{{ID: "work-vpn", Type: model.ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "work-tunnel"}}}
	d.cfg.Networks = []model.Network{{Name: "Ordinary", CIDR: "192.168.7.0/24", Mode: model.ModeSplit}}
	d.cfg.Clients = []model.Client{{IP: "192.168.7.6", Mode: model.ModeOff}}
	topology := netfilter.Topology{
		Ingress: netfilter.IngressSelection{Interfaces: d.cfg.LAN.IngressInterfaces()}, ScopeIfIndex: 2,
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

func assertGuardedScopeWithOrdinaryCore(t *testing.T, d *Daemon, runner *scopeRecoveryRunner, topology netfilter.Topology) {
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
