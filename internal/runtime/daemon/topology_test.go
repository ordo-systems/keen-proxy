package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type topologyCoreFirewallFunc func(context.Context, string, string, ...string) error

func (f topologyCoreFirewallFunc) Run(ctx context.Context, input, name string, args ...string) error {
	return f(ctx, input, name, args...)
}

func TestTopologyCoreRecoveryRegression(t *testing.T) {
	const decodeError = "sing-box configuration:"
	const compileError = "openwrt_scope: missing scoped group"
	guardFailure := errors.New("fixture guard transaction failed")
	for _, tt := range []struct {
		name                               string
		noScope, canceled, alreadyGuarded  bool
		reopened, rebind, failGuard        bool
		guard                              compile.ScopeGuard
		boundIndex                         int
		wantErr                            string
		wantGuard, wantClosed, wantWarning bool
	}{
		{name: "unscoped failure stops before recovery", noScope: true, wantErr: decodeError},
		{name: "canceled caller does not attempt recovery", canceled: true, rebind: true, boundIndex: 17, wantErr: decodeError},
		{name: "drop TCP candidate is already final", guard: compile.ScopeGuardDropTCP, wantErr: decodeError},
		{name: "guard error keeps candidate and listeners", failGuard: true, rebind: true, boundIndex: 17, wantErr: "replace OpenWrt scope firewall:", wantGuard: true, wantWarning: true},
		{name: "guard precedes DNS retirement and compile failure", boundIndex: 17, wantErr: compileError, wantGuard: true, wantClosed: true, wantWarning: true},
		{name: "already guarded fallback does not guard again", alreadyGuarded: true, wantErr: compileError, wantClosed: true, wantWarning: true},
		{name: "reopened DNS already has a guard", reopened: true, rebind: true, wantErr: compileError, wantClosed: true, wantWarning: true},
		{name: "keep TCP candidate falls back without a second guard", guard: compile.ScopeGuardKeepTCP, boundIndex: 17, wantErr: compileError, wantClosed: true, wantWarning: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.canceled {
				cancel()
			}
			var logs bytes.Buffer
			accepted := netfilter.Plan{FWMark: 0x100, OpenWrtScope: &netfilter.OpenWrtScopePlan{
				Ingress: "fixture-old", DNSListen: netip.MustParseAddrPort("192.0.2.53:15354"),
				Destinations: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}, TCPPort: 18082, ReplyMark: 12,
			}}
			ordinary := dnsfront.New(dnsfront.Config{})
			scoped := dnsfront.New(dnsfront.Config{})
			resolver := dnsfront.New(dnsfront.Config{})
			for _, server := range []*dnsfront.Server{ordinary, scoped, resolver} {
				t.Cleanup(func() { _ = server.Close() })
			}
			// The draft bytes cannot pass JSON decoding. The fallback's
			// missing group fails compilation before another core attempt.
			d := &Daemon{
				cfg: &model.Config{OpenWrtScope: &model.OpenWrtScope{Group: "absent"}},
				log: slog.New(slog.NewTextHandler(&logs, nil)),
				interceptionRuntime: interceptionRuntime{
					plan:              netfilter.Plan{ScopeGuardOnly: tt.alreadyGuarded},
					installedScope:    accepted,
					dns:               ordinary,
					dnsScoped:         scoped,
					dnsScopeResolver:  resolver,
					scopeBoundIfIndex: tt.boundIndex,
				},
			}
			generation := d.eng.Generation()
			metadata := &routeMetadata{cfg: d.cfg}
			d.apply.activeRouteMetadata.Store(metadata)
			d.dnsAdmission.Resume()
			guardCalls := 0
			d.opt.Firewall = &netfilter.Firewall{Run: topologyCoreFirewallFunc(func(gotCtx context.Context, input, name string, args ...string) error {
				guardCalls++
				assert.Equal(t, ctx, gotCtx, "guard must fence the accepted scope before fallback")
				assert.Equal(t, "nft", name, "guard must fence the accepted scope before fallback")
				assert.Equal(t, []string{"-f", "-"}, args, "guard must fence the accepted scope before fallback")
				assert.Contains(t, input, `iifname "fixture-old"`, "guard must fence the accepted scope before fallback")
				assert.Contains(t, input, "th dport 53 drop", "guard must fence the accepted scope before fallback")
				assert.NotContains(t, input, " tproxy ", "guard must fence the accepted scope before fallback")
				assert.NotContains(t, input, " dnat ", "guard must fence the accepted scope before fallback")
				assert.Same(t, scoped, d.dnsScoped, "guard must run before scoped DNS is retired")
				assert.Same(t, resolver, d.dnsScopeResolver, "guard must run before scoped DNS is retired")
				if d.mu.TryLock() {
					d.mu.Unlock()
					assert.Fail(t, "guard ran without the daemon lock")
				}
				if tt.failGuard {
					return guardFailure
				}
				return nil
			})}
			candidate := compile.Output{SingBox: []byte("{"), Plan: netfilter.Plan{Interfaces: []string{"fixture-new"}}}
			if !tt.noScope {
				candidate.Plan.OpenWrtScope = &netfilter.OpenWrtScopePlan{Ingress: "fixture-new"}
			}
			d.mu.Lock()
			got, err := d.applyTopologyCoreLocked(ctx, topology.Topology{}, ndmsRouting{}, scopeRefresh{
				guard: tt.guard, dnsReopened: tt.reopened, tcpRebind: tt.rebind,
			}, candidate)
			d.mu.Unlock()
			require.Error(t, err, "want %q", tt.wantErr)
			require.True(t, strings.HasPrefix(err.Error(), tt.wantErr), "returned error %v, want prefix %q", err, tt.wantErr)
			if tt.failGuard {
				require.ErrorIs(t, err, guardFailure)
			}
			wantOut := candidate
			if tt.wantClosed {
				wantOut = compile.Output{}
			}
			require.Equal(t, wantOut, got, "returned output")
			if tt.wantGuard {
				assert.Equal(t, 1, guardCalls, "guard calls")
			} else {
				assert.Equal(t, 0, guardCalls, "guard calls")
			}
			if tt.wantClosed {
				assert.Nil(t, d.dnsScoped, "fallback compiler failure retained scoped DNS")
				assert.Nil(t, d.dnsScopeResolver, "fallback compiler failure retained scoped DNS")
			} else {
				assert.Same(t, scoped, d.dnsScoped, "early failure retired the previously owned scoped DNS")
				assert.Same(t, resolver, d.dnsScopeResolver, "early failure retired the previously owned scoped DNS")
			}
			assert.Same(t, ordinary, d.dns, "failed attempt changed accepted core generation, ordinary DNS, binding, or scope ownership")
			assert.Equal(t, tt.boundIndex, d.scopeBoundIfIndex, "failed attempt changed accepted core generation, ordinary DNS, binding, or scope ownership")
			assert.Equal(t, tt.rebind, d.dnsResumeAfterFirewall, "failed attempt changed accepted core generation, ordinary DNS, binding, or scope ownership")
			assert.True(t, d.eng.Generation() == generation, "failed attempt changed accepted core generation, ordinary DNS, binding, or scope ownership")
			assert.Same(t, metadata, d.apply.activeRouteMetadata.Load(), "failed attempt changed accepted core generation, ordinary DNS, binding, or scope ownership")
			assert.Equal(t, tt.alreadyGuarded, d.plan.ScopeGuardOnly, "failed attempt changed accepted core generation, ordinary DNS, binding, or scope ownership")
			assert.Same(t, accepted.OpenWrtScope, d.installedScope.OpenWrtScope, "failed attempt changed accepted core generation, ordinary DNS, binding, or scope ownership")
			if tt.wantWarning {
				assert.Contains(t, logs.String(), "scoped core unavailable, restoring ordinary interception", "unexpected recovery diagnostic")
			} else {
				assert.NotContains(t, logs.String(), "scoped core unavailable, restoring ordinary interception", "unexpected recovery diagnostic")
			}
			assert.NotContains(t, logs.String(), "core restarted", "unexpected recovery diagnostic")
		})
	}
}

func TestTopologyFakeIPRecoveryRegression(t *testing.T) {
	const (
		checkPool   = "-w -t filter -C KEENPROXY_QUIC -d 198.18.0.0/15 -j REJECT"
		checkJump   = "-w -t filter -C FORWARD -j KEENPROXY_QUIC"
		missingLAN  = "primary LAN interface missing; FakeIP DNS fenced"
		guardFailed = "preserve FakeIP forwarding guard during DNS rebind"
		bindFailed  = "rebind ordinary FakeIP DNS"
	)
	guard := []string{checkPool, checkJump}
	detach := []string{
		"-w -t mangle -D PREROUTING -j KEENPROXY_UDP",
		"-w -t filter -D FORWARD -j KEENPROXY_DNS_GUARD",
		"-w -t filter -D INPUT -j KEENPROXY_DNS_GUARD",
		"-w -t nat -D PREROUTING -j KEENPROXY_DNS",
		"-w -t nat -D PREROUTING -j KEENPROXY_TCP",
	}
	for _, tc := range []struct {
		name                               string
		disabled, inactive, recovering     bool
		oldIndex, index, failingPoolChecks int
		canceled                           bool
		wantReady, wantFence, wantDetach   bool
		wantOps, wantWarnings              []string
	}{
		{name: "disabled", disabled: true, oldIndex: 41, index: 42, wantReady: true},
		{name: "same binding", oldIndex: 41, index: 41, wantReady: true},
		{name: "already rebound but still fenced", oldIndex: 41, index: 41, recovering: true, wantReady: true, wantOps: guard},
		{name: "inactive without a listener", inactive: true, index: 42, wantReady: true},
		{name: "inactive retires both listeners", oldIndex: 41, index: 42, inactive: true, wantReady: true, wantFence: true, wantOps: guard},
		{name: "missing primary", oldIndex: 41, wantFence: true, wantOps: guard, wantWarnings: []string{missingLAN}},
		{name: "missing primary retry", recovering: true, wantFence: true, wantOps: guard},
		{name: "replacement blocked by guard error", oldIndex: 41, index: 42, failingPoolChecks: 1, wantFence: true, wantOps: []string{checkPool}, wantWarnings: []string{guardFailed}},
		{name: "canceled guard check", oldIndex: 41, index: 42, canceled: true, wantFence: true, wantOps: []string{checkPool}},
		{name: "replacement only attempted after guard", oldIndex: 41, index: 42, wantFence: true, wantOps: guard, wantWarnings: []string{bindFailed}},
		{name: "absent listener rebuilt even if index unchanged", index: 42, recovering: true, wantFence: true, wantOps: guard, wantWarnings: []string{bindFailed}},
		{name: "inactive guard error detaches stale ingress", oldIndex: 41, inactive: true, failingPoolChecks: 1, wantFence: true, wantDetach: true,
			wantOps: append([]string{checkPool, checkPool, checkJump}, detach...), wantWarnings: []string{guardFailed}},
		{name: "inactive detach still pending when guard recheck fails", oldIndex: 41, inactive: true, failingPoolChecks: 2, wantFence: true, wantDetach: true,
			wantOps: append([]string{checkPool, checkPool}, detach...), wantWarnings: []string{guardFailed, "detach stale interception"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			cfg := &model.Config{
				LAN: model.LAN{Interface: "fixture-lan"},
				// Numeric address and invalid numeric port fail before any Linux
				// socket creation; non-Linux device binding fails even earlier.
				DNS:    model.DNS{Listen: "192.0.2.53:65536"},
				Groups: []model.Group{{Target: model.TargetDirect, FakeIP: true, Entries: []string{"fixture.test"}}},
			}
			d := &Daemon{
				cfg: cfg,
				log: slog.New(slog.NewTextHandler(&logs, nil)),
				interceptionRuntime: interceptionRuntime{
					plan:                   netfilter.Plan{FakeIP: !tc.disabled},
					planOn:                 true,
					ingressInstalled:       true,
					dnsResumeAfterFirewall: tc.recovering,
					dnsBoundIfIndex:        tc.oldIndex,
				},
			}
			d.dnsAdmission.Resume()
			var published *fakeIPState
			if tc.oldIndex != 0 {
				d.dns = dnsfront.New(dnsfront.Config{})
				d.dnsScoped = dnsfront.New(dnsfront.Config{})
				d.dnsPolicy = cfg
				if !tc.recovering {
					published = &fakeIPState{resolver: d.dns}
					d.fakeIP.Store(published)
				}
			}
			ordinary, scoped, policy := d.dns, d.dnsScoped, d.dnsPolicy
			boundIndex := tc.oldIndex
			if ordinary == nil && tc.index != 0 && tc.recovering {
				// No listener exists; the cached index alone cannot establish readiness.
				d.dnsBoundIfIndex = tc.index
				boundIndex = tc.index
			}
			if tc.wantFence {
				ordinary, scoped, policy, boundIndex, published = nil, nil, nil, 0, nil
			}
			assertDNSOwnership := func() {
				t.Helper()
				assert.True(t, d.dns == ordinary && d.dnsScoped == scoped && d.dnsPolicy == policy &&
					d.dnsBoundIfIndex == boundIndex && d.fakeIP.Load() == published,
					"DNS listener, policy, index or published FakeIP state has the wrong owner")
				assert.Equal(t, tc.recovering || tc.wantFence, d.dnsResumeAfterFirewall, "dnsResumeAfterFirewall")
				assert.Equal(t, tc.wantFence, d.dependenciesPending, "dependenciesPending")
				assert.Equal(t, tc.wantFence, d.planPending, "planPending")
			}

			var ops []string
			poolChecks := 0
			d.opt.Firewall = &netfilter.Firewall{IPTables: "fixture-iptables", Run: topologyFakeIPRunner(func(ctx context.Context, input, name string, args ...string) error {
				op := strings.Join(args, " ")
				ops = append(ops, op)
				assertDNSOwnership()
				assert.Equal(t, "fixture-iptables", name, "unexpected operation or rebind attempted before the guard: %s %q %s", name, input, op)
				assert.Empty(t, input, "unexpected operation or rebind attempted before the guard: %s %q %s", name, input, op)
				assert.NotContains(t, logs.String(), bindFailed, "unexpected operation or rebind attempted before the guard: %s %q %s", name, input, op)
				assert.Equal(t, tc.canceled, ctx.Err() != nil, "guard context error = %v, want canceled=%t", ctx.Err(), tc.canceled)
				if op == checkPool {
					poolChecks++
					if tc.canceled {
						return ctx.Err()
					}
					if poolChecks <= tc.failingPoolChecks {
						return errors.New("fixture pool check failed")
					}
					return nil
				}
				if op == checkJump {
					return nil
				}
				if slices.Contains(detach, op) {
					return &exec.ExitError{Stderr: []byte("Bad rule (does a matching rule exist in that chain?)")}
				}
				assert.Failf(t, "unexpected firewall operation", "%s", op)
				return errors.New("unexpected fixture command")
			})}

			topology := topology.Topology{PrimaryIfIndex: tc.index}
			if !tc.inactive {
				topology.Ingress.Interfaces = []string{"fixture-lan"}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.canceled {
				cancel()
			}
			d.mu.Lock()
			rebound, ready := d.prepareTopologyFakeIPLocked(ctx, topology)
			d.mu.Unlock()
			assert.False(t, rebound, "rebound")
			assert.Equal(t, tc.wantReady, ready, "ready")
			assertDNSOwnership()
			wantDetachPending := tc.wantDetach && tc.failingPoolChecks == 2
			assert.Equal(t, !tc.wantDetach, d.ingressInstalled, "ingressInstalled")
			assert.Equal(t, !tc.wantDetach || wantDetachPending, d.planOn, "planOn")
			assert.Equal(t, wantDetachPending, d.planDetachPending, "planDetachPending")
			if len(tc.wantOps) == 0 {
				assert.Empty(t, ops, "firewall operations")
			} else {
				assert.Equal(t, tc.wantOps, ops, "firewall operations")
			}
			remaining := logs.String()
			for _, warning := range tc.wantWarnings {
				line, rest, _ := strings.Cut(remaining, "\n")
				assert.Contains(t, line, warning, "warning")
				remaining = rest
			}
			assert.Empty(t, remaining, "unexpected warning")
		})
	}
}

type topologyFakeIPRunner func(context.Context, string, string, ...string) error

func (run topologyFakeIPRunner) Run(ctx context.Context, input, name string, args ...string) error {
	return run(ctx, input, name, args...)
}

func TestTopologyFakeIPGuardFailureDetachesOnlyIneligibleIngress(t *testing.T) {
	for _, tc := range []struct {
		name       string
		interfaces []string
		ifIndex    int
		wantDetach bool
	}{
		{name: "eligible replacement", interfaces: []string{"lan0"}, ifIndex: 43},
		{name: "no eligible LAN", interfaces: []string{}, wantDetach: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, _ := eventDaemon(t, time.Hour)
			runner := &topologyPoolCheckFailure{}
			d.opt.Firewall.Run = runner
			d.cfg.Intercept.Mode, d.plan.Mode = model.InterceptRedirect, model.InterceptRedirect
			d.cfg.LAN.Interface, d.plan.Interfaces = "lan0", []string{"lan0"}
			d.cfg.DNS.Listen = "127.0.0.1:0"
			d.plan.FakeIP = true
			d.dnsBoundIfIndex = 42
			listener := dnsfront.New(dnsfront.Config{Listen: "127.0.0.1:0", Admission: &d.dnsAdmission})
			require.NoError(t, listener.Start())
			t.Cleanup(func() { _ = listener.Close() })
			d.dnsAdmission.Resume()
			d.dns = listener
			t.Cleanup(d.closeDNSLocked)
			addr := listener.Addr()
			d.readTopology = func(*model.Config) (topology.Topology, error) {
				return topology.Topology{
					PrimaryIfIndex: tc.ifIndex,
					Ingress:        topology.IngressSelection{Interfaces: tc.interfaces},
				}, nil
			}

			d.checkFirewallEvent(t.Context(), "netfilter_hook")
			require.Equal(t, tc.wantDetach, runner.missing, "failed pool guard: detached TCP entry jump")
			require.Equal(t, 0, runner.applyCalls, "failed pool guard: restores")
			got := d.Status(t.Context())
			require.Empty(t, got.DNS, "failed pool guard reported services ready: DNS=%q firewall=%t", got.DNS, got.Firewall)
			require.False(t, got.Firewall, "failed pool guard reported services ready: DNS=%q firewall=%t", got.DNS, got.Firewall)
			packet, err := net.ListenPacket("udp4", addr)
			require.NoError(t, err, "stale UDP DNS socket was not released")
			defer packet.Close()
			stream, err := net.Listen("tcp4", addr)
			require.NoError(t, err, "stale TCP DNS socket was not released")
			defer stream.Close()
		})
	}
}

type topologyPoolCheckFailure struct{ watchdogRunner }

func (r *topologyPoolCheckFailure) Run(ctx context.Context, input, name string, args ...string) error {
	if name == "iptables" && slices.Equal(args, []string{"-w", "-t", "filter", "-C", netfilter.ChainQUIC, "-d", "198.18.0.0/15", "-j", "REJECT"}) {
		return errors.New("synthetic pool inspection failure")
	}
	return r.watchdogRunner.Run(ctx, input, name, args...)
}

func TestTopologyBudgetRejectionDetachesRulesForRetiredIngress(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.LAN.Interface, cfg.LAN.AdditionalInterfaces = "br0", []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.Clients = []model.Client{{MAC: budgetClientMAC, Mode: model.ModeOff}}
	// A direct-source binding makes budget errors carry the rejected member
	// projection, so they can be handled differently from other compile errors.
	const source = "192.0.2.78"
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "198.18.0.0/15", Mode: model.ModeSplit, DirectSourceIPv4: source}}
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
	t.Cleanup(d.shutdown)
	d.readDirectSources = func() ([]DirectSourceAddress, error) {
		return []DirectSourceAddress{{Address: source, Interface: "wan0"}}, nil
	}
	d.opt.ARPPath = oversizedIngressARP(t) // all the budget-expensive rows are on br0
	eligible := []string{"br1"}
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{Ingress: topology.IngressSelection{Interfaces: eligible}}, nil
	}
	require.NoError(t, d.Apply(t.Context(), cfg))
	require.False(t, runner.missing, "fixture did not install interception for br1")
	require.Contains(t, runner.restoreInput, "-i br1 ", "fixture did not install interception for br1")

	applies := runner.applyCalls
	eligible = []string{"br0"}
	d.checkFirewallEvent(t.Context(), "netfilter_hook")
	_, _, known, _ := d.AppliedIngress()
	require.True(t, runner.missing, "budget rejection kept retired ingress or installed a partial plan")
	require.False(t, known, "budget rejection kept retired ingress or installed a partial plan")
	require.Equal(t, applies, runner.applyCalls, "budget rejection kept retired ingress or installed a partial plan")

	d.opt.ARPPath = filepath.Join(t.TempDir(), "no-neighbors")
	d.checkFirewallEvent(t.Context(), "netfilter_hook")
	_, applied, known, _ := d.AppliedIngress()
	require.True(t, known, "recovery did not install only current br0 ingress: ingress=%+v", applied)
	require.Equal(t, []string{"br0"}, applied.Interfaces, "recovery did not install only current br0 ingress: ingress=%+v", applied)
	require.False(t, runner.missing, "recovery did not install only current br0 ingress: ingress=%+v", applied)
	require.Equal(t, applies+1, runner.applyCalls, "recovery did not install only current br0 ingress: ingress=%+v", applied)
	require.Contains(t, runner.restoreInput, "-i br0 ", "recovery did not install only current br0 ingress")
	require.NotContains(t, runner.restoreInput, "-i br1 ", "recovery did not install only current br0 ingress")
}

type topologyTransactionRunner struct {
	run     func(string, string, []string) error
	capture func(string, []string) ([]byte, error)
}

func (r topologyTransactionRunner) Run(_ context.Context, input, name string, args ...string) error {
	return r.run(input, name, args)
}

func (r topologyTransactionRunner) Capture(_ context.Context, name string, args ...string) ([]byte, error) {
	return r.capture(name, args)
}

func topologyTransactionFixture(t *testing.T, run, capture func(string) error) (*Daemon, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	cfg := &model.Config{LAN: model.LAN{Interface: "br-fixture"}}
	cfg.Defaults()
	d := &Daemon{
		cfg: cfg,
		log: slog.New(slog.NewTextHandler(&logs, nil)),
		interceptionRuntime: interceptionRuntime{
			plan:             netfilter.Plan{Interfaces: []string{"br-fixture"}},
			planOn:           true,
			ingressInstalled: true,
		},
	}
	d.opt.Firewall = &netfilter.Firewall{IPTables: "iptables", Run: topologyTransactionRunner{
		run: func(input, name string, args []string) error {
			switch {
			case name == "iptables" && input == "" && len(args) == 7 && args[3] == "-D":
				if err := run("detach"); err != nil {
					return err
				}
				return &exec.ExitError{Stderr: []byte("Bad rule (does a matching rule exist in that chain?)")}
			case name == "nft" && slices.Equal(args, []string{"-f", "-"}) &&
				strings.Contains(input, `iifname "br-scope"`) && strings.Contains(input, "th dport 53 drop"):
				return run("guard")
			default:
				assert.Failf(t, "unexpected firewall operation", "%s %v", name, args)
				return errors.New("unexpected fixture firewall operation")
			}
		},
		capture: func(name string, args []string) ([]byte, error) {
			switch {
			case name == "nft" && slices.Equal(args, []string{"-j", "-a", "list", "tables"}):
				return []byte(`{"nftables":[]}`), capture("inventory")
			case name == "nft" && slices.Equal(args, []string{"-j", "list", "table", "ip", "keenproxy_scope"}):
				return nil, capture("verify")
			default:
				assert.Failf(t, "unexpected firewall observation", "%s %v", name, args)
				return nil, errors.New("unexpected fixture firewall observation")
			}
		},
	}}
	return d, &logs
}

func TestTopologyRefreshSnapshotAdmission(t *testing.T) {
	failure := errors.New("fixture operation failed")
	for _, tt := range []struct {
		name, trace, diagnostic                          string
		cancel, duringRead, detach, rollback, scoped     bool
		noConfig, inactive, readError, firewallError, ok bool
		wantOn, wantPending, wantDetach                  bool
	}{
		{name: "canceled does not retry detach", cancel: true, detach: true, wantOn: true, wantDetach: true},
		{name: "detach failure stops before discovery", detach: true, firewallError: true, trace: "detach", diagnostic: "retry stale interception detach", wantOn: true, wantDetach: true},
		{name: "successful detach leaves inactive plan unread", detach: true, trace: "detach"},
		{name: "detached guard repaired before rollback veto", inactive: true, rollback: true, scoped: true, trace: "verify guard"},
		{name: "detached guard failure stops a pending refresh", inactive: true, scoped: true, firewallError: true, trace: "verify guard", diagnostic: "repair detached OpenWrt scope guard", wantPending: true},
		{name: "rollback veto", rollback: true, wantOn: true},
		{name: "absent configuration veto", noConfig: true, wantOn: true},
		{name: "inactive without pending work", inactive: true},
		{name: "unchanged plan accepts fresh snapshot", trace: "read", ok: true, wantOn: true},
		{name: "read failure retires stale interception", readError: true, trace: "read detach", diagnostic: failure.Error(), wantPending: true},
		{name: "cancellation during successful read fences old plan", duringRead: true, trace: "read", diagnostic: "context canceled", wantOn: true, wantPending: true, wantDetach: true},
		{name: "read error wins over cancellation", duringRead: true, readError: true, trace: "read", diagnostic: failure.Error(), wantOn: true, wantPending: true, wantDetach: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var trace []string
			record := func(step string) {
				if len(trace) == 0 || trace[len(trace)-1] != step {
					trace = append(trace, step)
				}
			}
			d, logs := topologyTransactionFixture(t, func(step string) error {
				record(step)
				if tt.firewallError {
					return failure
				}
				return nil
			}, func(step string) error { record(step); return failure })
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.cancel {
				cancel()
			}
			d.planOn, d.planDetachPending = !tt.inactive, tt.detach
			d.ingressInstalled = d.planOn
			if tt.rollback {
				d.apply.rollbackPending = &model.Config{}
			}
			if tt.noConfig {
				d.cfg = nil
			}
			if tt.scoped {
				d.installedScope = netfilter.Plan{FWMark: 0x100, OpenWrtScope: &netfilter.OpenWrtScopePlan{
					Ingress: "br-scope", DNSListen: netip.MustParseAddrPort("192.0.2.53:15354"),
					Destinations: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}, TCPPort: 18082, ReplyMark: 12,
				}}
				d.planPending = tt.firewallError
			}
			old := topology.Topology{PrimaryIfIndex: 41}
			next := topology.Topology{PrimaryIfIndex: 42, Ingress: topology.IngressSelection{Interfaces: []string{"br-fixture"}}}
			d.topology = old
			d.readTopology = func(cfg *model.Config) (topology.Topology, error) {
				record("read")
				if d.mu.TryLock() {
					d.mu.Unlock()
					assert.Fail(t, "topology read escaped the daemon lock")
				}
				if !assert.NotNil(t, cfg, "refresh read did not use the installed configuration") ||
					!assert.Same(t, d.cfg, cfg, "refresh read did not use the installed configuration") {
					return topology.Topology{}, failure
				}
				if tt.duringRead {
					cancel()
				}
				if tt.readError {
					return next, failure
				}
				return next, nil
			}

			d.mu.Lock()
			got, ok := d.refreshTopologyLocked(ctx)
			d.mu.Unlock()
			want, accepted := topology.Topology{}, old
			if tt.ok {
				want, accepted = next, next
			}
			assert.Equal(t, tt.ok, ok, "refresh ok")
			assert.Equal(t, want, got, "refresh topology")
			assert.Equal(t, accepted, d.topology, "accepted topology")
			if wantTrace := strings.Fields(tt.trace); len(wantTrace) == 0 {
				assert.Empty(t, trace, "refresh steps")
			} else {
				assert.Equal(t, wantTrace, trace, "refresh steps")
			}
			assert.Equal(t, tt.wantOn, d.planOn, "planOn")
			assert.Equal(t, tt.wantPending, d.planPending, "planPending")
			assert.Equal(t, tt.wantDetach, d.planDetachPending, "planDetachPending")
			if tt.diagnostic == "" {
				assert.Empty(t, logs.String(), "refresh diagnostic")
			} else {
				assert.Contains(t, logs.String(), tt.diagnostic, "refresh diagnostic")
			}
		})
	}
}

func TestTopologyPreparationSnapshotOrder(t *testing.T) {
	failure := errors.New("fixture detach or discovery failure")
	for _, tt := range []struct {
		name, source, trace, notice, detail       string
		cancel, afterRead, missing, scope, fakeIP bool
		detach, fail, reverse, empty, normalize   bool
		wantStartup, wantDetach                   bool
		cause, secondary                          error
	}{
		{name: "cancellation precedes detach and confirmation", cancel: true, detach: true, source: "confirmed", wantStartup: true, wantDetach: true, cause: errProtectionPreflight, secondary: context.Canceled},
		{name: "failed detach precedes snapshot diagnostics", detach: true, fail: true, source: "confirmed", trace: "detach", wantStartup: true, wantDetach: true, cause: errProtectionPreflight, secondary: failure},
		{name: "confirmation bypasses startup and live read after detach", detach: true, source: "confirmed", trace: "detach", notice: "br-skipped: fixture confirmed", wantStartup: true},
		{name: "reverse migration defers native detach", detach: true, reverse: true, source: "confirmed", notice: "br-skipped: fixture confirmed", wantStartup: true, wantDetach: true},
		{name: "startup consumed without re-logging ingress", source: "startup"},
		{name: "scope rejection still consumes startup", source: "startup", scope: true, missing: true, fakeIP: true, cause: compile.ErrOpenWrtScopeTopology, detail: "fixture scope unavailable"},
		{name: "scope error takes precedence over missing FakeIP primary", scope: true, missing: true, fakeIP: true, trace: "read", notice: "br-skipped: fixture live", cause: compile.ErrOpenWrtScopeTopology, detail: "fixture scope unavailable"},
		{name: "FakeIP with eligible ingress requires primary", missing: true, fakeIP: true, trace: "read", notice: "br-skipped: fixture live", cause: errProtectionPreflight, detail: `FakeIP primary LAN interface "br-fixture" is missing`},
		{name: "FakeIP with explicitly empty ingress needs no primary", missing: true, fakeIP: true, empty: true, trace: "read", notice: "br-skipped: fixture live"},
		{name: "live snapshot normalizes unspecified ingress", normalize: true, trace: "read", notice: "br-skipped: fixture live"},
		{name: "successful live read honors late cancellation", afterRead: true, trace: "read", cause: errProtectionPreflight, secondary: context.Canceled},
		{name: "live read error wins over late cancellation", afterRead: true, fail: true, trace: "read", cause: errProtectionPreflight, secondary: failure},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var trace []string
			record := func(step string) error {
				if len(trace) == 0 || trace[len(trace)-1] != step {
					trace = append(trace, step)
				}
				if tt.fail {
					return failure
				}
				return nil
			}
			d, logs := topologyTransactionFixture(t, record, record)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.cancel {
				cancel()
			}
			d.planDetachPending = tt.detach
			if tt.reverse {
				d.plan.Backend = model.FirewallBackendNFTables
			}
			cfg := *d.cfg
			if tt.fakeIP {
				cfg.Groups = []model.Group{{Name: "fakeip", Target: model.TargetDirect, FakeIP: true, Entries: []string{"fixture.example"}}}
			}
			snapshot := func(source string, index int) topology.Topology {
				if tt.missing {
					index = 0
				}
				topology := topology.Topology{PrimaryIfIndex: index, Ingress: topology.IngressSelection{
					Interfaces: []string{"br-fixture"},
					Skipped:    []topology.IngressSkip{{Interface: "br-skipped", Reason: "fixture " + source}},
				}}
				switch {
				case tt.empty:
					topology.Ingress.Interfaces = []string{}
				case tt.normalize:
					topology.Ingress.Interfaces = nil
				}
				if tt.scope {
					topology.ScopeUnavailable = "fixture scope unavailable"
				}
				return topology
			}
			startup := snapshot("startup", 17)
			confirmed := snapshot("confirmed", 23)
			live := snapshot("live", 29)
			// Fresh fixtures keep expected slices independent of the inputs.
			wantStartup := snapshot("startup", 17)
			wantConfirmed := snapshot("confirmed", 23)
			wantLive := snapshot("live", 29)
			var supplied *topology.Topology
			if tt.source != "" {
				d.apply.startupTopology = &startup
			}
			if tt.source == "confirmed" {
				supplied = &confirmed
			}
			d.readTopology = func(got *model.Config) (topology.Topology, error) {
				assert.Same(t, &cfg, got, "live discovery did not use the candidate configuration")
				if tt.afterRead {
					cancel()
				}
				return live, record("read")
			}
			d.mu.Lock()
			got, err := d.prepareTopologyLocked(ctx, &cfg, supplied)
			d.mu.Unlock()
			for _, input := range []struct {
				name      string
				got, want topology.Topology
			}{
				{"confirmed", confirmed, wantConfirmed},
				{"startup", startup, wantStartup},
				{"live", live, wantLive},
			} {
				assert.Equal(t, input.want, input.got, "preparation modified %s input", input.name)
			}
			want := wantLive
			switch tt.source {
			case "confirmed":
				want = wantConfirmed
			case "startup":
				want = wantStartup
			}
			switch {
			case tt.cause != nil:
				want = topology.Topology{}
				assert.ErrorIs(t, err, tt.cause)
				if tt.secondary != nil {
					assert.ErrorIs(t, err, tt.secondary)
				}
				if tt.detail != "" && err != nil {
					assert.Contains(t, err.Error(), tt.detail)
				}
			case err != nil:
				assert.NoError(t, err, "unexpected preparation error")
			case tt.normalize:
				want.Ingress.Interfaces = []string{"br-fixture"}
			}
			var pending *topology.Topology
			if tt.wantStartup {
				pending = &startup
			}
			assert.Equal(t, want, got, "prepared topology")
			if pending == nil {
				assert.Nil(t, d.apply.startupTopology, "startup topology")
			} else {
				assert.Same(t, pending, d.apply.startupTopology, "startup topology")
			}
			if wantTrace := strings.Fields(tt.trace); len(wantTrace) == 0 {
				assert.Empty(t, trace, "preparation steps")
			} else {
				assert.Equal(t, wantTrace, trace, "preparation steps")
			}
			assert.Equal(t, tt.wantDetach, d.planDetachPending, "planDetachPending")
			if tt.notice == "" {
				assert.Empty(t, logs.String(), "preparation diagnostic")
			} else {
				assert.Contains(t, logs.String(), tt.notice, "preparation diagnostic")
			}
		})
	}
}

func TestTopologyRebuildRestoresAcceptedNeighborsOnFailure(t *testing.T) {
	for _, tt := range []struct {
		name, diagnostic string
		publish          bool
	}{
		{name: "compiler rejects before touching rule-set storage", diagnostic: "recompile topology change"},
		{name: "rule-set publication fails before core activation", diagnostic: "publish topology change", publish: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			detaches := 0
			d, logs := topologyTransactionFixture(t, func(step string) error {
				assert.Equal(t, "detach", step, "failure path attempted %q", step)
				detaches++
				return nil
			}, func(step string) error {
				assert.Failf(t, "failure path attempted observation", "%q", step)
				return errors.New("unexpected observation")
			})
			dir := t.TempDir()
			d.opt.ARPPath = filepath.Join(dir, "arp")
			require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte("IP address HW type Flags HW address Mask Device\n192.0.2.22 0x1 0x2 02:00:00:00:00:22 * br-next\n"), 0o600))
			d.opt.RuleSetDir = filepath.Join(dir, "rule-sets")
			if tt.publish {
				// A regular file in place of the directory makes publication
				// fail before the real engine could start.
				require.NoError(t, os.WriteFile(d.opt.RuleSetDir, []byte("accepted fixture"), 0o600))
			} else {
				d.cfg.OpenWrtScope = &model.OpenWrtScope{Group: "missing"}
			}
			acceptedIP, observedIP := netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("192.0.2.22")
			d.neighbors.Unique = map[string]devices.ARPBinding{"02:00:00:00:00:11": {IP: acceptedIP, Interface: "br-fixture"}}
			d.topology = topology.Topology{PrimaryIfIndex: 41, Ingress: topology.IngressSelection{Interfaces: []string{"br-fixture"}}}
			generation := d.eng.Generation()
			d.mu.Lock()
			got, ok := d.rebuildTopologyPlanLocked(t.Context(),
				topology.Topology{PrimaryIfIndex: 42, Ingress: topology.IngressSelection{Interfaces: []string{"br-next"}}}, scopeRefresh{}, true, false)
			d.mu.Unlock()
			assert.False(t, ok, "failed rebuild ok")
			assert.Equal(t, topology.Topology{}, got, "failed rebuild topology")
			assert.True(t, d.eng.Generation() == generation, "failed rebuild generation")
			assert.Len(t, d.neighbors.Unique, 1, "failed candidate changed accepted state or lost newer ownership evidence")
			assert.Equal(t, acceptedIP, d.neighbors.Unique["02:00:00:00:00:11"].IP, "failed candidate changed accepted state or lost newer ownership evidence")
			assert.Equal(t, "02:00:00:00:00:22", d.observedOwners[observedIP], "failed candidate changed accepted state or lost newer ownership evidence")
			assert.Equal(t, 41, d.topology.PrimaryIfIndex, "failed candidate changed accepted state or lost newer ownership evidence")
			assert.Equal(t, []string{"br-fixture"}, d.plan.Interfaces, "failed candidate changed accepted state or lost newer ownership evidence")
			assert.NotZero(t, detaches, "rebuild cleanup detaches")
			assert.False(t, d.planOn, "rebuild cleanup planOn")
			assert.False(t, d.ingressInstalled, "rebuild cleanup ingressInstalled")
			assert.True(t, d.planPending, "rebuild cleanup planPending")
			assert.False(t, d.planDetachPending, "rebuild cleanup planDetachPending")
			assert.Equal(t, tt.publish, d.dependenciesPending, "rebuild cleanup dependenciesPending")
			assert.Contains(t, logs.String(), tt.diagnostic, "rebuild cleanup diagnostic")
			if tt.publish {
				raw, err := os.ReadFile(d.opt.RuleSetDir)
				if assert.NoError(t, err, "failed publication changed accepted storage") {
					assert.Equal(t, "accepted fixture", string(raw), "failed publication changed accepted storage")
				}
			} else {
				_, err := os.Stat(d.opt.RuleSetDir)
				assert.ErrorIs(t, err, os.ErrNotExist, "uncompilable candidate touched rule-set storage")
			}
		})
	}
}
