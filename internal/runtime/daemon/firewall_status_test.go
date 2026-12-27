package daemon

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
)

func TestFirewallInstallPublicationRegression(t *testing.T) {
	const (
		applyFailed  = "apply_failed"
		verifyFailed = "verify_failed"
		firstJump    = "nat PREROUTING KEENPROXY_TCP"
	)
	legacyApply := []string{"restore", firstJump, "nat PREROUTING KEENPROXY_DNS",
		"filter FORWARD KEENPROXY_QUIC", "filter INPUT KEENPROXY_DNS_GUARD", "filter FORWARD KEENPROXY_DNS_GUARD"}
	legacyApplyAndVerify := append(slices.Clone(legacyApply), legacyApply[1:]...)
	nativeApply := []string{"inventory", "validate", "commit", "verify inventory"}
	rejected := errors.New("synthetic firewall failure")
	tests := []struct {
		name                         string
		native, fakeIP, pendingFence bool
		applyError, verifyError      bool
		canceled                     bool
		wantCalls                    []string
		wantCode, wantDiagnostic     string
	}{
		{name: "legacy_publishes_without_second_check", wantCalls: legacyApply},
		{name: "apply_failure_does_not_verify_or_publish", applyError: true, wantCode: applyFailed,
			pendingFence: true, wantCalls: []string{"restore"}},
		{name: "native_checks_committed_hooks", native: true, wantCalls: append(slices.Clone(nativeApply), "verify hooks")},
		{name: "native_missing_table_stays_pending", native: true, verifyError: true, wantCode: verifyFailed,
			wantCalls: nativeApply, wantDiagnostic: "verify interception: ip keenproxy  \u2192  (missing_table)"},
		{name: "canceled_native_parent_stops_before_route_or_rules", native: true, canceled: true, wantCode: applyFailed},
		{name: "bound_fence_requires_second_check", pendingFence: true, wantCalls: legacyApplyAndVerify},
		{name: "bound_fence_failure_stays_pending", pendingFence: true, verifyError: true, wantCode: verifyFailed,
			wantCalls:      append(slices.Clone(legacyApply), firstJump),
			wantDiagnostic: "verify interception: nat PREROUTING \u2192 KEENPROXY_TCP (execution_failed)"},
		{name: "fakeip_guard_failure_uses_specific_diagnostic", fakeIP: true, verifyError: true, wantCode: verifyFailed,
			wantCalls:      append(slices.Clone(legacyApplyAndVerify), "verify pool fence"),
			wantDiagnostic: "verify FakeIP interception: filter KEENPROXY_QUIC \u2192 REJECT (execution_failed)"},
		{name: "fakeip_guard_verified_while_startup_blocked", fakeIP: true,
			wantCalls: append(slices.Clone(legacyApplyAndVerify), "verify pool fence")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			previous := time.Unix(1, 0)
			d := Daemon{
				cfg: &model.Config{Intercept: model.Intercept{Mode: model.InterceptRedirect}},
				interceptionRuntime: interceptionRuntime{
					plan: netfilter.Plan{Backend: model.FirewallBackendIPTables, Mode: model.InterceptRedirect,
						Interfaces: []string{"br-lan"}, DNSPort: 1053, TCPPort: 19080, FakeIP: tt.fakeIP},
					firewallRun:      firewallReconciliation{generation: 2, at: previous, lastError: "prior_error"},
					ingressInstalled: true,
					planOn:           tt.applyError,
					planPending:      true,
				},
				deviceRuntime: deviceRuntime{boundClientFencePending: tt.pendingFence},
				apply:         applyRuntime{revisionEpoch: "test"},
			}
			if tt.native {
				d.plan.Backend = model.FirewallBackendNFTables
			}
			if tt.fakeIP {
				d.apply.startupBlocked = make(chan struct{})
				d.fakeIP.Store(&fakeIPState{})
			}
			parent, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			if tt.canceled {
				d.plan.Mode = model.InterceptTProxy
				cancel()
			}
			d.checkTProxyRoute = func(netfilter.TProxyRoute) (bool, error) {
				require.FailNow(t, "route inspection reached the in-memory callback unexpectedly")
				return false, rejected
			}
			d.acquireTProxyRoute = func(netfilter.TProxyRoute) (func() error, error) {
				require.FailNow(t, "route acquisition reached the in-memory callback unexpectedly")
				return nil, rejected
			}

			var calls []string
			var nativeCtx context.Context
			start := time.Now()
			record := func(ctx context.Context, op string) {
				t.Helper()
				calls = append(calls, op)
				assert.False(t, d.ingressInstalled, "%s: ingress published before firewall work completed", op)
				assert.Nil(t, d.fakeIP.Load(), "%s: FakeIP published before firewall work completed", op)
				assert.Equal(t, uint64(2), d.firewallRun.generation, "%s: reconciliation published before firewall work completed", op)
				assert.Equal(t, "prior_error", d.firewallRun.lastError, "%s: reconciliation published before firewall work completed", op)
				if !tt.native {
					assert.True(t, ctx == parent, "%s: legacy callback did not receive caller context", op)
					return
				}
				deadline, ok := ctx.Deadline()
				assert.True(t, ok, "%s: native callback did not receive a live bounded context", op)
				assert.False(t, deadline.Before(start), "%s: native callback did not receive a live bounded context", op)
				assert.False(t, deadline.After(time.Now().Add(10*time.Second)), "%s: native callback did not receive a live bounded context", op)
				assert.NoError(t, ctx.Err(), "%s: native callback did not receive a live bounded context", op)
				if nativeCtx != nil {
					assert.True(t, ctx == nativeCtx, "%s: native callbacks did not share one budget", op)
				}
				nativeCtx = ctx
			}
			var firstChecks int
			var committed bool
			d.opt.Firewall = &netfilter.Firewall{
				IPTables: "fake-iptables", Restore: "fake-restore",
				Run: firewallPlanRunner{
					run: func(ctx context.Context, input, name string, args ...string) error {
						switch {
						case name == "fake-restore" && input != "" && slices.Equal(args, []string{"-w", "--noflush"}):
							record(ctx, "restore")
							assert.True(t, d.planOn, "partially committed rules would not be owned for cleanup")
							if tt.applyError {
								return rejected
							}
						case name == "fake-iptables" && len(args) == 7 && args[3] == "-C" && args[5] == "-j":
							op := args[2] + " " + args[4] + " " + args[6]
							record(ctx, op)
							if op == firstJump {
								firstChecks++
								if firstChecks == 2 && tt.verifyError && !tt.fakeIP {
									return rejected
								}
							}
						case name == "fake-iptables" && slices.Equal(args, []string{
							"-w", "-t", "filter", "-C", "KEENPROXY_QUIC", "-d", "198.18.0.0/15", "-j", "REJECT",
						}):
							record(ctx, "verify pool fence")
							if tt.verifyError {
								return rejected
							}
						case name == "nft" && input != "" && slices.Equal(args, []string{"-c", "-f", "-"}):
							record(ctx, "validate")
						case name == "nft" && input != "" && slices.Equal(args, []string{"-f", "-"}):
							record(ctx, "commit")
							assert.True(t, d.planOn, "partially committed rules would not be owned for cleanup")
							committed = true
						default:
							require.FailNowf(t, "unexpected in-memory firewall operation", "%q %v", name, args)
						}
						return nil
					},
					capture: func(ctx context.Context, name string, args ...string) ([]byte, error) {
						switch {
						case name == "nft" && slices.Equal(args, []string{"-j", "-a", "list", "tables"}):
							if committed {
								record(ctx, "verify inventory")
								if !tt.verifyError {
									return []byte(`{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}},` +
										`{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"keenproxy-managed-v1"}}]}`), nil
								}
							} else {
								record(ctx, "inventory")
							}
							return []byte(`{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}}]}`), nil
						case name == "nft" && slices.Equal(args, []string{"-j", "-a", "-s", "list", "table", "ip", "keenproxy"}):
							record(ctx, "verify hooks")
							return []byte(nftLifecycleInstalled), nil
						}
						require.FailNowf(t, "unexpected in-memory firewall query", "%q %v", name, args)
						return nil, rejected
					},
				},
			}

			err := d.installFirewall(parent)
			switch {
			case tt.canceled:
				assert.ErrorIs(t, err, context.Canceled, "canceled installation")
			case tt.applyError:
				assert.ErrorIs(t, err, rejected, "failed commit lost its cause")
			case tt.verifyError:
				assert.EqualError(t, err, tt.wantDiagnostic, "verification error")
			default:
				assert.NoError(t, err, "installation failed")
			}
			assert.Equal(t, tt.wantCalls, calls, "firewall operations")
			if tt.native && !tt.canceled {
				if assert.NotNil(t, nativeCtx, "native install did not cancel its own budget at return") {
					assert.Same(t, context.Canceled, nativeCtx.Err(), "native install did not cancel its own budget at return")
				}
				assert.NoError(t, parent.Err(), "native install canceled parent context")
			}

			var status FirewallStatus
			d.snapshotFirewallStatusLocked(d.cfg, &status)
			wantGeneration, wantIngress := "test:fw:2", tt.wantCode == ""
			if wantIngress {
				wantGeneration = "test:fw:3"
			}
			if assert.NotNil(t, status.Generation, "missing reconciliation generation") {
				assert.Equal(t, wantGeneration, *status.Generation, "wrong reconciliation generation")
			}
			if assert.NotNil(t, status.LastReconcile, "missing reconciliation time") {
				assert.True(t, status.LastReconcile.After(previous), "wrong reconciliation time: %v", status.LastReconcile)
			}
			if tt.wantCode == "" {
				assert.Nil(t, status.LastError, "unexpected reconciliation diagnostic")
			} else if assert.NotNil(t, status.LastError, "missing reconciliation diagnostic") {
				assert.Equal(t, tt.wantCode, *status.LastError, "last reconciliation diagnostic")
			}
			assert.Equal(t, wantIngress, d.ingressInstalled, "installation lifecycle: ingress")
			assert.Equal(t, !wantIngress, d.planPending, "installation lifecycle: pending")
			assert.Equal(t, !tt.canceled, d.planOn, "installation lifecycle: on")
			assert.Nil(t, d.fakeIP.Load(), "installation lifecycle: active FakeIP")
			_, ingress, published, _ := d.AppliedIngress()
			assert.Equal(t, wantIngress && !tt.fakeIP, published, "applied ingress = %+v", ingress)
			if published {
				assert.Equal(t, []string{"br-lan"}, ingress.Interfaces, "applied ingress = %+v", ingress)
			}
		})
	}
}

func TestFirewallLifecycleStateRetainsResidualTableAfterClose(t *testing.T) {
	for _, tt := range []struct {
		name    string
		present *bool
		want    string
	}{
		{"unobserved table", nil, "inactive"},
		{"absent table", new(false), "inactive"},
		{"residual table", new(true), "incomplete"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := &Daemon{closed: true}
			d.mu.Lock()
			defer d.mu.Unlock()
			require.Equal(t, tt.want, d.firewallLifecycleStateLocked(false, tt.present), "closed firewall lifecycle state")
		})
	}
}

type firewallPlanRunner struct {
	run     func(context.Context, string, string, ...string) error
	capture func(context.Context, string, ...string) ([]byte, error)
}

func (r firewallPlanRunner) Run(ctx context.Context, input, name string, args ...string) error {
	if r.run == nil {
		return errors.New("firewall plan fake does not support command execution")
	}
	return r.run(ctx, input, name, args...)
}

func (r firewallPlanRunner) Capture(ctx context.Context, name string, args ...string) ([]byte, error) {
	if r.capture == nil {
		return nil, errors.New("firewall plan fake does not support output capture")
	}
	return r.capture(ctx, name, args...)
}

func TestFirewallPlanScopeTransactions(t *testing.T) {
	const guard, restore, probe, activate, remove = "guard scope", "restore ordinary rules", "probe fw4", "activate scope", "remove scope"
	for _, tt := range []struct {
		name, fail    string
		guard, scoped bool
		owned         bool
		wantCalls     []string
		wantOwned     bool
		wantInstalled string
		wantPlanOn    bool
	}{
		{name: "guard rejected", fail: guard, guard: true, scoped: true, wantCalls: []string{guard}, wantOwned: true},
		{name: "guard survives failed restore", fail: restore, guard: true, scoped: true, wantCalls: []string{guard, restore}, wantOwned: true, wantInstalled: "candidate", wantPlanOn: true},
		{name: "guard stays closed", guard: true, scoped: true, wantCalls: []string{guard, restore}, wantOwned: true, wantInstalled: "candidate", wantPlanOn: true},
		{name: "legacy restore rejected before scope", fail: restore, scoped: true, wantCalls: []string{restore}, wantPlanOn: true},
		{name: "fw4 probe rejected before claiming scope", fail: probe, scoped: true, wantCalls: []string{restore, probe}, wantPlanOn: true},
		{name: "scope may commit before cancellation", fail: activate, scoped: true, wantCalls: []string{restore, probe, activate}, wantOwned: true, wantPlanOn: true},
		{name: "activate scope after ordinary rules", scoped: true, wantCalls: []string{restore, probe, activate}, wantOwned: true, wantInstalled: "candidate", wantPlanOn: true},
		{name: "unowned scope not touched", wantCalls: []string{restore}, wantPlanOn: true},
		{name: "remove old scope after ordinary rules", owned: true, wantCalls: []string{restore, remove}, wantPlanOn: true},
		{name: "failed cleanup retains old scope", owned: true, fail: remove, wantCalls: []string{restore, remove}, wantOwned: true, wantInstalled: "previous", wantPlanOn: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, _ := eventDaemon(t, time.Hour)
			d.planOn, d.planPending, d.ingressInstalled = false, true, true
			d.plan.ScopeGuardOnly, d.plan.DNSPort, d.plan.FWMark = tt.guard, 15353, 0x100
			d.route.Mark = d.plan.FWMark
			if tt.scoped {
				d.plan.OpenWrtScope = &netfilter.OpenWrtScopePlan{
					Ingress: "candidate", DNSListen: netip.MustParseAddrPort("192.0.2.5:15354"),
					TCPPort: 18082, ReplyMark: 0x2000c, Destinations: []netip.Prefix{netip.MustParsePrefix("10.77.0.80/32")},
				}
			}
			if tt.owned {
				d.scopeMayExist = true
				d.installedScope.OpenWrtScope = &netfilter.OpenWrtScopePlan{Ingress: "previous"}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			rejected := errors.New("synthetic transaction rejection")
			if tt.fail == activate {
				rejected = context.Canceled
			}
			var calls []string
			d.opt.Firewall.Run = firewallPlanRunner{run: func(_ context.Context, input, name string, args ...string) error {
				var op string
				switch {
				case name == "iptables-restore" && slices.Contains(args, "--test"):
					return nil
				case name == "iptables-restore":
					op = restore
					assert.True(t, d.planOn, "partially committed ordinary rules would not be owned for cleanup")
				case name == "iptables" && slices.Contains(args, "-C"):
					return nil
				case name == "nft" && slices.Equal(args, []string{"list", "table", "inet", "fw4"}):
					op = probe
				case name == "nft" && strings.Contains(input, "tproxy to"):
					op = activate
				case name == "nft" && strings.Contains(input, "table ip keenproxy_scope {"):
					op = guard
				case name == "nft" && input == "add table ip keenproxy_scope\ndelete table ip keenproxy_scope\n":
					op = remove
				default:
					assert.Failf(t, "unexpected fake command", "%s %v", name, args)
					return rejected
				}
				if op == guard || op == activate {
					assert.True(t, d.scopeMayExist, "%s reached the kernel before possible scope ownership was recorded", op)
				}
				calls = append(calls, op)
				if op != tt.fail {
					return nil
				}
				if op == activate {
					cancel() // The atomic batch may already have committed.
				}
				return rejected
			}}

			err := d.installFirewallPlan(ctx)
			if tt.fail == "" {
				require.NoError(t, err, "rejected operation = %q", tt.fail)
			} else {
				require.ErrorIs(t, err, rejected, "rejected operation = %q", tt.fail)
			}
			require.Equal(t, tt.wantCalls, calls, "commands")
			var installed string
			if s := d.installedScope.OpenWrtScope; s != nil {
				installed = s.Ingress
			}
			require.False(t, d.ingressInstalled, "ingress=%t on=%t pending=%t scope possibly owned=%t installed scope=%q",
				d.ingressInstalled, d.planOn, d.planPending, d.scopeMayExist, installed)
			require.Equal(t, tt.wantPlanOn, d.planOn, "planOn")
			require.Equal(t, tt.fail != "", d.planPending, "planPending")
			require.Equal(t, tt.wantOwned, d.scopeMayExist, "scopeMayExist")
			require.Equal(t, tt.wantInstalled, installed, "installed scope")
		})
	}
}

func TestFirewallPlanNativeRoutePrecedesRuleWrites(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		name := "route failure"
		if canceled {
			name = "canceled before route acquisition"
		}
		t.Run(name, func(t *testing.T) {
			d, _ := eventDaemon(t, time.Hour)
			native := &nativeLifecycleRunner{}
			d.opt.Firewall.Run = native
			d.planOn, d.ingressInstalled = false, true
			d.plan.Backend = model.FirewallBackendNFTables
			d.plan.FakeIP, d.plan.Interfaces = true, nil
			d.fakeIP.Store(&fakeIPState{})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cause := errors.New("synthetic policy route failure")
			releases := 0
			d.routeRelease = func() error {
				releases++
				return cause
			}
			d.checkTProxyRoute = func(netfilter.TProxyRoute) (bool, error) {
				assert.Fail(t, "inspected a route for a plan without ingress")
				return false, cause
			}
			d.acquireTProxyRoute = func(netfilter.TProxyRoute) (func() error, error) {
				assert.Fail(t, "acquired a lease for a plan without ingress")
				return nil, cause
			}
			want := 1
			if canceled {
				cancel()
				want, cause = 0, context.Canceled
			}
			err := d.installFirewallPlan(ctx)
			require.ErrorIs(t, err, cause, "wrong install cause: %v", err)
			if canceled {
				require.NotErrorIs(t, err, errPolicyRouteAcquisition, "wrong install cause: %v", err)
			} else {
				require.ErrorIs(t, err, errPolicyRouteAcquisition, "wrong install cause: %v", err)
			}
			require.Equal(t, want, releases, "route was not released before rule writes: releases=%d checks=%d commits=%d legacy=%d",
				releases, native.nftChecks, native.nftCommits, native.applyCalls)
			require.Zero(t, native.nftChecks, "nftChecks")
			require.Zero(t, native.nftCommits, "nftCommits")
			require.Zero(t, native.applyCalls, "applyCalls")
			require.False(t, d.planOn, "guarded install failure lost its pending/FakeIP fence")
			require.True(t, d.planPending, "guarded install failure lost its pending/FakeIP fence")
			require.False(t, d.ingressInstalled, "guarded install failure lost its pending/FakeIP fence")
			require.True(t, d.dnsResumeAfterFirewall, "guarded install failure lost its pending/FakeIP fence")
			require.Nil(t, d.fakeIP.Load(), "guarded install failure lost its pending/FakeIP fence")
		})
	}
}

func TestAcceptedFirewallOwnsPendingRepairAndDNSAdmission(t *testing.T) {
	const separatelyFenced = "healthy with separate DNS fence"
	for _, mode := range []string{"stopped", "detaching", "rolling back", "canceled", "pending", "healthy", separatelyFenced} {
		t.Run(mode, func(t *testing.T) {
			d, runner := eventDaemon(t, time.Hour)
			d.plan.Mode, runner.missing, runner.applyDelay = model.InterceptRedirect, false, 0
			d.dnsResumeAfterFirewall = mode != separatelyFenced
			d.dnsAdmission.Suspend()

			// Resolve takes a policy snapshot only when the fallback shape is
			// configured. Keep that shape without any usable upstream: require
			// bootstrap for the empty endpoint and veto plaintext independently.
			var admitted bool
			resolver := dnsfront.New(dnsfront.Config{
				Admission: &d.dnsAdmission,
				SnapshotQuery: func(ctx context.Context) context.Context {
					admitted = true
					return ctx
				},
				RequireBootstrap: true,
				DirectFallback:   true,
				Route:            "connection:synthetic",
				UDPFallback:      netip.MustParseAddrPort("127.0.0.1:1"),
				AllowUDPFallback: func(context.Context) bool { return false },
				Upstreams:        []model.Upstream{{Kind: model.UpstreamTLS}},
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					assert.Fail(t, "in-memory admission probe unexpectedly dialed")
					return nil, errors.New("unexpected admission probe dial")
				},
			})
			defer resolver.Close()
			query := new(dns.Msg).SetQuestion("admission.test.", dns.TypeAAAA)
			probeAdmission := func() bool {
				t.Helper()
				admitted = false
				reply := resolver.Resolve(t.Context(), query)
				require.Equal(t, dns.RcodeServerFailure, reply.Rcode, "admission probe did not fail without an upstream: %v", reply)
				require.Empty(t, reply.Answer, "admission probe did not fail without an upstream: %v", reply)
				return admitted
			}
			require.False(t, probeAdmission(), "suspended DNS gate admitted a query before firewall reconciliation")

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch mode {
			case "stopped":
				d.planOn = false
			case "detaching":
				d.planDetachPending, d.planPending = true, true
			case "rolling back":
				d.apply.rollbackPending, d.planPending = d.cfg, true
			case "canceled":
				d.planPending = true
				cancel()
			case "pending":
				d.planOn, d.planPending = false, true
			}

			d.checkAcceptedFirewall(ctx, "watchdog")
			entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
			if mode == "pending" {
				require.Equal(t, 1, runner.applyCalls, "pending plan did not verify and publish one repair: applies=%d restored=%d audit=%+v", runner.applyCalls, d.restored, entries)
				require.False(t, d.planPending)
				require.True(t, d.planOn)
				require.Equal(t, 1, d.restored)
				require.Equal(t, uint64(1), d.firewallRun.generation)
				require.Len(t, entries, 1)
				require.NotNil(t, entries[0].Firewall)
				require.Equal(t, "restored", entries[0].Firewall.Outcome)
			} else {
				require.Zero(t, runner.applyCalls, "unnecessary legacy reconciliation: applies=%d audit=%+v status=%+v", runner.applyCalls, entries, d.firewallRun)
				require.Empty(t, entries)
				require.Zero(t, d.firewallRun.generation)
				require.True(t, d.firewallRun.at.IsZero())
			}
			wantDNS := mode == "pending" || mode == "healthy"
			wantIngress := wantDNS || mode == separatelyFenced
			require.Equal(t, wantIngress, d.ingressInstalled, "ingress installed=%t, DNS still fenced=%t; want ingress=%t", d.ingressInstalled, d.dnsResumeAfterFirewall, wantIngress)
			require.Equal(t, !wantIngress, d.dnsResumeAfterFirewall, "ingress installed=%t, DNS still fenced=%t; want ingress=%t", d.ingressInstalled, d.dnsResumeAfterFirewall, wantIngress)
			require.Equal(t, wantDNS, probeAdmission(), "DNS admission open")
		})
	}
}

func TestAcceptedFirewallPreservesForeignOrUnreadableNativeTables(t *testing.T) {
	const private = "synthetic-private-inspection-output"
	for _, tt := range []struct{ name, response, wantReason string }{
		{"foreign", `{"nftables":[{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"administrator-owned"}}]}`, "nft_foreign_table"},
		{"unreadable", "", "execution_failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, _ := eventDaemon(t, time.Hour)
			d.plan.Backend, d.plan.Mode = model.FirewallBackendNFTables, model.InterceptRedirect
			d.plan.DNSPort = 1053
			d.ingressInstalled, d.planPending = true, true
			d.opt.Firewall.Run = firewallPlanRunner{
				run: func(_ context.Context, _ string, name string, args ...string) error {
					assert.Failf(t, "unconfirmed drift attempted a firewall write", "%s %v", name, args)
					return errors.New(private)
				},
				capture: func(_ context.Context, name string, args ...string) ([]byte, error) {
					assert.Equal(t, "nft", name, "unexpected inspection: %s %v", name, args)
					assert.Equal(t, []string{"-j", "-a", "list", "tables"}, args, "unexpected inspection: %s %v", name, args)
					if tt.response == "" {
						return nil, errors.New(private)
					}
					return []byte(tt.response), nil
				},
			}
			for range 2 {
				d.checkAcceptedFirewall(t.Context(), "fw4_event")
			}
			entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
			require.False(t, d.ingressInstalled, "unknown table altered firewall readiness or did not audit exactly once: %+v", entries)
			require.True(t, d.planPending)
			require.Zero(t, d.restored)
			require.Equal(t, "inspect_failed", d.firewallRun.lastError)
			require.Len(t, entries, 1)
			require.NotNil(t, entries[0].Firewall)
			event := entries[0].Firewall
			require.NotNil(t, event.Before, "incorrect or unsafe inspection evidence: %+v / %s", event, entries[0].Details)
			require.Equal(t, tt.wantReason, event.Before.Reason)
			require.Empty(t, event.Before.Error)
			require.Equal(t, "inspect_failed", event.Outcome)
			require.NotNil(t, event.DurationMS)
			require.NotContains(t, entries[0].Details, private)
		})
	}
}

func TestFirewallPlanNDMSFailureKeepsGenericDiagnostic(t *testing.T) {
	d, runner := watchdogStageDaemon(t)
	d.plan = netfilter.Plan{Mode: model.InterceptRedirect, Interfaces: []string{"lan0"}, TCPPort: 15080}
	var log bytes.Buffer
	d.log = slog.New(slog.NewTextHandler(&log, nil))
	const private = "synthetic-private-restore-output"
	runner.applyErr = errors.New(private)

	d.commitWatchdogNeighborPlanLocked(t.Context(), d.plan, d.neighbors, ndmsRouting{}, true, false)

	require.Equal(t, 1, runner.applyCalls, "NDMS rejection did not leave dependencies pending: applies=%d pending=%t status=%+v",
		runner.applyCalls, d.dependenciesPending, d.firewallRun)
	require.True(t, d.dependenciesPending)
	require.Equal(t, "apply_failed", d.firewallRun.lastError)
	require.Contains(t, log.String(), "NDMS routing update could not be installed")
	require.NotContains(t, log.String(), private)
}

type repairAttemptExitOne struct{}

func (repairAttemptExitOne) Error() string { return "synthetic jump failure" }
func (repairAttemptExitOne) ExitCode() int { return 1 }

func TestFirewallRepairAttemptRegression(t *testing.T) {
	const (
		guard = "check pool guard"
		write = "write plan"
		check = "verify plan"
		route = "acquire route"
		probe = "read nft inventory"
		dry   = "validate nft plan"
	)
	tcpFailure := journal.FirewallCheck{
		Table: "nat", Chain: "PREROUTING", Target: "KEENPROXY_TCP", ExitCode: 1,
	}
	insert := tcpFailure
	insert.Reason = "command_failed"
	verify := tcpFailure
	verify.Reason, verify.Error = "check_failed", "synthetic jump failure"
	canceled := verify
	canceled.ExitCode, canceled.Reason, canceled.Error = -1, "canceled", "context canceled"
	routeRestore := journal.RestoreDiagnostic{
		Wait: true, ExitCode: 2, Line: 7, Table: "nat", Operation: "append_rule", Chain: "SYNTHETIC", Target: "RETURN",
	}
	routeInsert := journal.FirewallCheck{
		Table: "filter", Chain: "FORWARD", Target: "SYNTHETIC", ExitCode: 5, Reason: "synthetic_route_detail",
	}
	for _, tt := range []struct {
		name, failure                          string
		native, fakeIP, recovering, noIngress  bool
		want                                   journal.FirewallEvent
		calls                                  []string
		pending, owned, publishedBeforeInstall bool
	}{
		{name: "verified legacy write", calls: []string{write, check}, owned: true,
			want: journal.FirewallEvent{Outcome: "restored"}},
		{name: "restore rejection is not a verification failure", failure: "restore", calls: []string{write}, pending: true, owned: true,
			want: journal.FirewallEvent{Outcome: "apply_failed", ApplyError: "synthetic restore failure",
				Restore: &journal.RestoreDiagnostic{Wait: true, ExitCode: -1}}},
		{name: "failed insertion uses installation evidence", failure: "insert", calls: []string{write}, pending: true, owned: true,
			want: journal.FirewallEvent{Outcome: "apply_failed", ApplyError: "synthetic jump failure", Insert: &insert}},
		{name: "missing legacy jump is retryable without a pending plan", failure: "verify", calls: []string{write, check}, owned: true,
			want: journal.FirewallEvent{Outcome: "verify_failed", After: &verify}},
		{name: "cancellation during the FakeIP verification", failure: "cancel-check", fakeIP: true,
			calls: []string{write, check}, pending: true, owned: true,
			want: journal.FirewallEvent{Outcome: "verify_failed", After: &canceled}},
		{name: "route failure takes priority over nested install diagnostics", failure: "route", native: true, pending: true,
			calls: []string{route}, want: journal.FirewallEvent{Outcome: "route_failed", Restore: &routeRestore, Insert: &routeInsert}},
		{name: "native cancellation before writes", failure: "cancel-first", native: true, pending: true,
			want: journal.FirewallEvent{Outcome: "apply_failed", ApplyError: "context canceled"}},
		{name: "native cancellation during write keeps cleanup ownership", failure: "cancel-write", native: true, pending: true, owned: true,
			calls: []string{probe, dry, write}, want: journal.FirewallEvent{Outcome: "apply_failed", ApplyError: "apply nftables firewall: context canceled"}},
		{name: "native verification cannot read the output", failure: "unsupported", native: true, pending: true, owned: true,
			calls: []string{probe, dry, write, check}, want: journal.FirewallEvent{Outcome: "inspect_unsupported",
				After: &journal.FirewallCheck{Table: "ip keenproxy", ExitCode: -1, Reason: "nft_output_unsupported"}}},
		{name: "native missing table is retryable with a pending plan", native: true, pending: true, owned: true,
			calls: []string{probe, dry, write, check}, want: journal.FirewallEvent{Outcome: "verify_failed",
				After: &journal.FirewallCheck{Table: "ip keenproxy", ExitCode: -1, Reason: "missing_table"}}},
		{name: "FakeIP guard rejection does not replace the plan", failure: "guard", fakeIP: true, recovering: true,
			calls: []string{guard}, pending: true, owned: true, publishedBeforeInstall: true,
			want: journal.FirewallEvent{Outcome: "apply_failed", ApplyError: "check FakeIP pool rejection: synthetic guard failure"}},
		{name: "FakeIP guard cleanup cannot hide lost verification", failure: "verify-and-guard", fakeIP: true, recovering: true,
			calls: []string{guard, write, check, guard}, pending: true, owned: true,
			want: journal.FirewallEvent{Outcome: "verify_failed", After: &verify}},
		{name: "FakeIP activation failure uses a safe diagnostic", fakeIP: true, recovering: true,
			calls: []string{guard, write, check, guard}, pending: true, owned: true,
			want: journal.FirewallEvent{Outcome: "apply_failed", ApplyError: "apply interception configuration"}},
		{name: "verified FakeIP plan without ingress leaves DNS fenced", fakeIP: true, recovering: true, noIngress: true,
			calls: []string{guard, write, check}, owned: true,
			want: journal.FirewallEvent{Outcome: "restored"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			d := &Daemon{
				cfg: &model.Config{},
				log: slog.New(slog.NewTextHandler(io.Discard, nil)),
				interceptionRuntime: interceptionRuntime{
					plan: netfilter.Plan{Mode: model.InterceptRedirect, FakeIP: tt.fakeIP,
						DNSPort: 1053, TCPPort: 15080},
					planOn:                 tt.publishedBeforeInstall,
					ingressInstalled:       tt.publishedBeforeInstall || !tt.native,
					dnsResumeAfterFirewall: tt.recovering,
				},
			}
			if !tt.noIngress {
				d.plan.Interfaces = []string{"lan0"}
			}
			if tt.native {
				d.plan.Backend = model.FirewallBackendNFTables
			}
			if tt.failure == "route" {
				d.plan.Mode, d.plan.FWMark, d.cfg.Intercept.RouteTable = model.InterceptTProxy, 0x100, 123
			}
			if tt.failure == "cancel-first" {
				cancel()
			}
			// A reader that retained the old FakeIP policy must stop seeing it
			// before verifying the new plan. No DNS server or engine is started.
			peer := netip.MustParseAddr("192.0.2.10")
			if tt.failure == "cancel-check" {
				d.fakeIP.Store(&fakeIPState{
					plan:    netfilter.Plan{Interfaces: []string{"lan0"}, Sources: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}},
					address: func(string) (netip.Addr, bool) { return netip.Addr{}, false },
				})
				require.NotNil(t, d.clientFakeIP(peer).Address, "preexisting FakeIP policy is not visible to the reader")
			}

			var calls []string
			var written, applyJumpChecked, verificationFailed, poolVerified bool
			unexpected := errors.New("unexpected synthetic firewall operation")
			d.acquireTProxyRoute = func(r netfilter.TProxyRoute) (func() error, error) {
				calls = append(calls, route)
				if tt.failure != "route" || r.Mark != 0x100 || r.Table != 123 {
					assert.Failf(t, "unexpected route acquisition", "%+v", r)
					return nil, unexpected
				}
				return nil, errors.Join(
					&netfilter.RestoreFailure{Wait: true, ExitCode: 2, Line: 7, Table: "nat", Operation: "append_rule", Chain: "SYNTHETIC", Target: "RETURN", Err: errors.New("synthetic route detail")},
					&netfilter.JumpInsertFailure{Jump: netfilter.Jump{Table: "filter", From: "FORWARD", To: "SYNTHETIC"}, ExitCode: 5, Reason: "synthetic_route_detail", Err: errors.New("synthetic jump detail")},
				)
			}
			d.opt.Firewall = &netfilter.Firewall{IPTables: "fake-iptables", Restore: "fake-restore", Run: firewallPlanRunner{
				run: func(gotCtx context.Context, input, name string, args ...string) error {
					assert.True(t, gotCtx == ctx, "firewall operation did not retain the attempt context")
					switch {
					case name == "nft" && slices.Equal(args, []string{"-c", "-f", "-"}):
						calls = append(calls, dry)
						return nil
					case name == "fake-restore", name == "nft" && slices.Equal(args, []string{"-f", "-"}):
						calls = append(calls, write)
						written = true
						assert.NotEmpty(t, input, "rules reached the writer without taking cleanup ownership and withdrawing ingress")
						assert.False(t, d.ingressInstalled, "rules reached the writer without taking cleanup ownership and withdrawing ingress")
						assert.True(t, d.planOn, "rules reached the writer without taking cleanup ownership and withdrawing ingress")
						switch tt.failure {
						case "restore":
							return errors.New("synthetic restore failure")
						case "cancel-write":
							cancel()
							return gotCtx.Err()
						}
						return nil
					case name == "fake-iptables" && len(args) >= 7 && args[3] == "-C":
						switch {
						case args[4] == "KEENPROXY_QUIC" && args[5] == "-d":
							if applyJumpChecked && !verificationFailed && !poolVerified {
								poolVerified = true // This is the pool check at the end of verification.
								return nil
							}
							calls = append(calls, guard)
							if tt.failure == "guard" || tt.failure == "verify-and-guard" && written {
								return errors.New("synthetic guard failure")
							}
							return nil
						case args[2] == "nat" && args[4] == "PREROUTING" && args[6] == "KEENPROXY_TCP":
							if !applyJumpChecked {
								applyJumpChecked = true
								if tt.failure == "insert" {
									return repairAttemptExitOne{}
								}
								return nil
							}
							calls = append(calls, check)
							switch tt.failure {
							case "verify", "verify-and-guard":
								verificationFailed = true
								return repairAttemptExitOne{}
							case "cancel-check":
								done := make(chan bool)
								go func() {
									cancel()
									done <- d.clientFakeIP(peer).Address != nil
								}()
								assert.False(t, <-done, "DNS still sees the previous FakeIP policy during verification")
								return gotCtx.Err()
							}
						}
						return nil
					case name == "fake-iptables" && len(args) >= 8 && args[3] == "-I" && args[7] == "KEENPROXY_TCP":
						return repairAttemptExitOne{}
					}
					assert.Failf(t, "unexpected fake write or probe", "%s %v", name, args)
					return unexpected
				},
				capture: func(gotCtx context.Context, name string, args ...string) ([]byte, error) {
					if gotCtx != ctx || name != "nft" || !slices.Equal(args, []string{"-j", "-a", "list", "tables"}) {
						assert.Failf(t, "unexpected fake inventory", "%s %v", name, args)
						return nil, unexpected
					}
					if written {
						calls = append(calls, check)
						if tt.failure == "unsupported" {
							return []byte(`{"nftables":[{"metainfo":{"json_schema_version":99}}]}`), nil
						}
					} else {
						calls = append(calls, probe)
					}
					return []byte(`{"nftables":[{"table":{"family":"inet","name":"fw4","handle":5}}]}`), nil
				},
			}}

			before := &journal.FirewallCheck{Reason: "original observation"}
			event := journal.FirewallEvent{
				Trigger: "watchdog", Before: before, Outcome: "stale outcome", ApplyError: "stale error",
				After: &journal.FirewallCheck{}, Insert: &journal.FirewallCheck{}, Restore: &journal.RestoreDiagnostic{},
			}
			d.mu.Lock()
			d.applyAndVerifyFirewall(ctx, &event)
			d.mu.Unlock()
			assert.Equal(t, tt.calls, calls, "attempt sequence")
			want := tt.want
			want.Trigger, want.Before = "watchdog", before
			if tt.failure == "route" {
				want.ApplyError = "acquire TPROXY policy route: synthetic route detail\nsynthetic jump detail"
			}
			if tt.failure == "unsupported" {
				if assert.NotNil(t, event.After, "unsupported verification omitted the raw observation before outer recovery accounting") &&
					assert.NotEmpty(t, event.After.Error, "unsupported verification omitted the raw observation before outer recovery accounting") {
					after := *event.After
					after.Error = ""
					event.After = &after
				}
			}
			assert.Same(t, before, event.Before)
			assert.Equal(t, "original observation", before.Reason)
			assert.Equal(t, want, event)
			assert.Equal(t, tt.pending, d.planPending, "planPending")
			assert.Equal(t, tt.owned, d.planOn, "planOn")
			assert.Equal(t, tt.publishedBeforeInstall, d.ingressInstalled, "ingressInstalled")
			assert.Equal(t, tt.recovering || tt.noIngress, d.dnsResumeAfterFirewall, "dnsResumeAfterFirewall")
			assert.Nil(t, d.fakeIP.Load(), "fakeIP")
		})
	}
}

// statusProbe answers only read commands, entirely from synthetic observations.
type statusProbe struct {
	t         *testing.T
	calls     []string
	nft       map[string]string
	legacyErr error
}

func (p *statusProbe) Run(_ context.Context, input, name string, args ...string) error {
	require.Equal(p.t, "iptables", name, "unexpected firewall operation: %s %v", name, args)
	require.Empty(p.t, input, "unexpected firewall operation: %s %v", name, args)
	require.Contains(p.t, args, "-C", "unexpected firewall operation: %s %v", name, args)
	p.calls = append(p.calls, "iptables check")
	return p.legacyErr
}

func (p *statusProbe) Capture(_ context.Context, name string, args ...string) ([]byte, error) {
	call := name + " " + strings.Join(args, " ")
	p.calls = append(p.calls, call)
	reply, ok := p.nft[call]
	require.True(p.t, ok, "unexpected firewall query: %s", call)
	return []byte(reply), nil
}

func TestFirewallStatusConfigPriority(t *testing.T) {
	const list = "nft list tables"
	initial := &model.Config{Firewall: model.Firewall{Backend: "nftables"}}
	current := &model.Config{}
	rollback := &model.Config{LAN: model.LAN{Interface: "br-lan"}, Firewall: model.Firewall{Backend: "nftables"}}
	rollback.Intercept.Mode, rollback.Intercept.FWMark, rollback.Intercept.RouteTable = model.InterceptTProxy, 0x4000, 121
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	probe := &statusProbe{t: t, nft: map[string]string{list: "table inet fw4\n"}}
	d := &Daemon{
		opt:                 Options{Firewall: &netfilter.Firewall{Run: probe}},
		runCtx:              t.Context(),
		apply:               applyRuntime{revisionEpoch: "synthetic"},
		interceptionRuntime: interceptionRuntime{firewallRun: firewallReconciliation{generation: 35, at: at, lastError: "timeout"}},
	}
	d.checkTProxyRoute = func(route netfilter.TProxyRoute) (bool, error) {
		probe.calls = append(probe.calls, "route")
		assert.Equal(t, netfilter.TProxyRoute{Mark: 0x4000, Table: 121, Interfaces: []string{"br-lan"}}, route, "route probe")
		return true, nil
	}

	want := FirewallStatus{Backend: "iptables", State: "unknown", Hooks: map[string]bool{}, ProcessRunning: true}
	check := func(wantCalls ...string) FirewallStatus {
		t.Helper()
		probe.calls = nil
		got := d.FirewallStatus(t.Context())
		require.Equal(t, want, got)
		require.Equal(t, wantCalls, probe.calls)
		return got
	}
	check() // Reconciliation evidence is not published without any configuration.

	d.opt.InitialConfig = initial
	want.Backend, want.TablePresent = "nftables", new(false)
	want.Generation, want.LastReconcile, want.LastError = new("synthetic:fw:z"), &at, new("timeout")
	check(list)

	d.cfg = current
	want.Backend, want.TablePresent = "iptables", nil
	check()

	d.apply.rollbackPending = rollback
	want.Backend, want.TablePresent = "nftables", new(false)
	want.TProxyMark, want.TProxyRoute = new("0x4000"), new(true)
	got := check("route", list)

	// Results outlive the lock and can be altered by callers without corrupting
	// future reports or the reconciliation evidence.
	*got.LastReconcile = time.Time{}
	*got.LastError = "changed"
	*got.Generation = "changed"
	got.Hooks["unrelated"] = true
	check("route", list)
}

func TestFirewallStatusRouteAndStatePrecedence(t *testing.T) {
	failure := errors.New("synthetic private route or firewall error")
	for _, tt := range []struct {
		name               string
		state              string
		route              *bool
		planOn             bool
		missingJump        bool
		stopped, closed    bool
		requestCanceled    bool
		pending, detaching bool
		blocked            bool
	}{
		{name: "verified route", state: "active", route: new(true), planOn: true},
		{name: "missing route", state: "incomplete", route: new(false), planOn: true},
		{name: "unknown route with live rules", state: "unknown", planOn: true},
		{name: "unknown route with missing rules", state: "incomplete", planOn: true, missingJump: true},
		{name: "canceled process with live rules", state: "incomplete", route: new(true), planOn: true, stopped: true},
		{name: "closed process with live rules", state: "incomplete", route: new(true), planOn: true, closed: true},
		{name: "canceled request with live rules", state: "unknown", route: new(true), planOn: true, requestCanceled: true},
		{name: "pending and blocked", state: "incomplete", route: new(true), pending: true, blocked: true},
		{name: "detach still pending after close", state: "incomplete", route: new(true), detaching: true, closed: true},
		{name: "blocked without rules", state: "inactive", route: new(true), blocked: true},
		{name: "closed without rules", state: "inactive", route: new(true), closed: true},
		{name: "no evidence", state: "unknown", route: new(true)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Only the eligible interface may appear in the route probe.
			cfg := &model.Config{LAN: model.LAN{Interface: "br-lan", AdditionalInterfaces: []string{"br-wan"}}}
			cfg.Intercept.Mode, cfg.Intercept.FWMark, cfg.Intercept.RouteTable = model.InterceptTProxy, 0x2000, 120
			probe := &statusProbe{t: t}
			if tt.missingJump {
				probe.legacyErr = failure
			}
			runCtx, stop := context.WithCancel(t.Context())
			defer stop()
			if tt.stopped {
				stop()
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.requestCanceled {
				cancel()
			}
			d := &Daemon{
				opt:    Options{Firewall: &netfilter.Firewall{Run: probe, IPTables: "iptables"}},
				cfg:    cfg,
				runCtx: runCtx,
				closed: tt.closed,
				interceptionRuntime: interceptionRuntime{
					plan:              netfilter.Plan{Mode: model.InterceptTProxy, Interfaces: []string{"br-lan"}},
					planOn:            tt.planOn,
					planPending:       tt.pending,
					planDetachPending: tt.detaching,
				},
			}
			if tt.blocked {
				d.apply.startupBlocked = make(chan struct{})
			}
			d.checkTProxyRoute = func(route netfilter.TProxyRoute) (bool, error) {
				probe.calls = append(probe.calls, "route")
				assert.Equal(t, netfilter.TProxyRoute{Mark: 0x2000, Table: 120, Interfaces: []string{"br-lan"}}, route, "route probe")
				if tt.route == nil {
					return false, failure
				}
				return *tt.route, nil
			}
			got := d.FirewallStatus(ctx)
			want := FirewallStatus{
				Backend: "iptables", State: tt.state, Hooks: map[string]bool{},
				ProcessRunning: !tt.stopped && !tt.closed, TProxyMark: new("0x2000"), TProxyRoute: tt.route,
			}
			assert.Equal(t, want, got)
			wantCalls := []string{"route"}
			if tt.planOn {
				n := 6 // Five common jumps plus UDP TPROXY.
				if tt.missingJump {
					n = 1
				}
				wantCalls = append(wantCalls, slices.Repeat([]string{"iptables check"}, n)...)
			}
			assert.Equal(t, wantCalls, probe.calls)
		})
	}
}

func TestFirewallStatusWithoutIngressNeedsNoPolicyRoute(t *testing.T) {
	cfg := &model.Config{LAN: model.LAN{Interface: "br-wan"}}
	cfg.Intercept.Mode, cfg.Intercept.FWMark, cfg.Intercept.RouteTable = model.InterceptTProxy, 0x2000, 120
	d := &Daemon{
		opt:    Options{Firewall: &netfilter.Firewall{Run: &statusProbe{t: t}, IPTables: "iptables"}},
		cfg:    cfg,
		runCtx: t.Context(),
		interceptionRuntime: interceptionRuntime{
			plan: netfilter.Plan{Mode: model.InterceptTProxy}, planOn: true,
		},
	}
	d.checkTProxyRoute = func(netfilter.TProxyRoute) (bool, error) {
		assert.Fail(t, "inspected a route for a plan without ingress")
		return false, nil
	}
	got := d.FirewallStatus(t.Context())
	assert.Equal(t, "active", got.State)
	assert.Nil(t, got.TProxyRoute)
}

func TestFirewallStatusNativeInspectionEvidence(t *testing.T) {
	const (
		list       = "nft list tables"
		owner      = "nft -a list table ip keenproxy"
		inventory  = "nft -j -a list tables"
		hooks      = "nft -j -a -s list table ip keenproxy"
		ownedTable = `{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}},{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"keenproxy-managed-v1"}}]}`
		ownedText  = "table ip keenproxy { # handle 42\n\tcomment \"keenproxy-managed-v1\"\n}\n"
	)
	for _, tt := range []struct {
		name, backend string
		mode          model.InterceptMode
		replies       map[string]string
		calls         []string
		state         string
		present       *bool
		activeHooks   map[string]bool
		planOn        bool
	}{
		{name: "previous legacy plan", backend: "iptables", mode: model.InterceptRedirect, planOn: true,
			replies: map[string]string{list: "table ip keenproxy\n", owner: ownedText}, calls: []string{list, owner},
			state: "incomplete", present: new(true)},
		{name: "native plan without mode", backend: "nftables", planOn: true,
			replies: map[string]string{list: "table inet fw4\n"}, calls: []string{list},
			state: "incomplete", present: new(false)},
		{name: "residual table without a plan",
			replies: map[string]string{list: "table ip keenproxy\n", owner: ownedText}, calls: []string{list, owner},
			state: "incomplete", present: new(true)},
		{name: "fallback ownership denied", backend: "iptables", mode: model.InterceptRedirect, planOn: true,
			replies: map[string]string{list: "table ip keenproxy\n", owner: strings.Replace(ownedText, "keenproxy-managed-v1", "other-owner", 1)},
			calls:   []string{list, owner}, state: "unknown"},
		{name: "owned table with broken hook dump", backend: "nftables", mode: model.InterceptRedirect, planOn: true,
			replies: map[string]string{inventory: ownedTable, hooks: "synthetic private nft tool output"},
			calls:   []string{inventory, hooks}, state: "unknown", present: new(true)},
		{name: "observed hook drift", backend: "nftables", mode: model.InterceptRedirect, planOn: true,
			replies: map[string]string{inventory: ownedTable, hooks: strings.Replace(nftLifecycleInstalled, `"port":1053`, `"port":1054`, 1)},
			calls:   []string{inventory, hooks}, state: "incomplete", present: new(true),
			activeHooks: map[string]bool{"dns": false, "tcp_redirect": true, "quic_guard": true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			probe := &statusProbe{t: t, nft: tt.replies}
			d := &Daemon{
				opt:    Options{Firewall: &netfilter.Firewall{Run: probe}},
				cfg:    &model.Config{Firewall: model.Firewall{Backend: "nftables"}},
				runCtx: t.Context(),
				interceptionRuntime: interceptionRuntime{
					planOn: tt.planOn,
					plan:   netfilter.Plan{Backend: tt.backend, Mode: tt.mode, Interfaces: []string{"br-lan"}, DNSPort: 1053, TCPPort: 19080},
				},
			}
			got := d.FirewallStatus(t.Context())
			wantHooks := tt.activeHooks
			if wantHooks == nil {
				wantHooks = map[string]bool{}
			}
			assert.Equal(t, "nftables", got.Backend)
			assert.True(t, got.ProcessRunning)
			assert.Equal(t, tt.state, got.State)
			assert.Equal(t, tt.present, got.TablePresent)
			assert.Nil(t, got.LastError)
			assert.NotNil(t, got.Hooks)
			assert.Equal(t, wantHooks, got.Hooks)
			assert.Equal(t, tt.calls, probe.calls)
		})
	}
}
