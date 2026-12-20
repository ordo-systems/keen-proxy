package daemon

import (
	"bytes"
	"context"
	"errors"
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
			inspections := 0
			d.checkTProxyRoute = func(netfilter.TProxyRoute) (bool, error) {
				inspections++
				return false, cause
			}
			d.acquireTProxyRoute = func(netfilter.TProxyRoute) (func() error, error) {
				assert.Fail(t, "acquired a lease without a successful inspection")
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
			require.Equal(t, want, inspections, "route was not checked before rule writes: inspections=%d checks=%d commits=%d legacy=%d",
				inspections, native.nftChecks, native.nftCommits, native.applyCalls)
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
