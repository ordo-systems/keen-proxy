package daemon

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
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
				t.Fatal("route inspection reached the in-memory callback unexpectedly")
				return false, rejected
			}
			d.acquireTProxyRoute = func(netfilter.TProxyRoute) (func() error, error) {
				t.Fatal("route acquisition reached the in-memory callback unexpectedly")
				return nil, rejected
			}

			var calls []string
			var nativeCtx context.Context
			start := time.Now()
			record := func(ctx context.Context, op string) {
				t.Helper()
				calls = append(calls, op)
				if d.ingressInstalled || d.fakeIP.Load() != nil ||
					d.firewallRun.generation != 2 || d.firewallRun.lastError != "prior_error" {
					t.Errorf("%s: ingress or reconciliation published before firewall work completed", op)
				}
				if !tt.native {
					if ctx != parent {
						t.Errorf("%s: legacy callback did not receive caller context", op)
					}
					return
				}
				deadline, ok := ctx.Deadline()
				if !ok || deadline.Before(start) || deadline.After(time.Now().Add(10*time.Second)) || ctx.Err() != nil {
					t.Errorf("%s: native callback did not receive a live bounded context", op)
				}
				if nativeCtx != nil && ctx != nativeCtx {
					t.Errorf("%s: native callbacks did not share one budget", op)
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
							if !d.planOn {
								t.Error("partially committed rules would not be owned for cleanup")
							}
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
							if !d.planOn {
								t.Error("partially committed rules would not be owned for cleanup")
							}
							committed = true
						default:
							t.Fatalf("unexpected in-memory firewall operation: %q %v", name, args)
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
						t.Fatalf("unexpected in-memory firewall query: %q %v", name, args)
						return nil, rejected
					},
				},
			}

			err := d.installFirewall(parent)
			switch {
			case tt.canceled:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("canceled installation returned %v", err)
				}
			case tt.applyError:
				if !errors.Is(err, rejected) {
					t.Errorf("failed commit lost its cause: %v", err)
				}
			case tt.verifyError:
				if err == nil || err.Error() != tt.wantDiagnostic {
					t.Errorf("verification error = %v, want %q", err, tt.wantDiagnostic)
				}
			default:
				if err != nil {
					t.Errorf("installation ended with %v", err)
				}
			}
			if !slices.Equal(calls, tt.wantCalls) {
				t.Errorf("firewall operations = %v, want %v", calls, tt.wantCalls)
			}
			if tt.native && !tt.canceled && (nativeCtx == nil || nativeCtx.Err() != context.Canceled || parent.Err() != nil) {
				t.Error("native install did not cancel its own budget at return")
			}

			var status FirewallStatus
			d.snapshotFirewallStatusLocked(d.cfg, &status)
			wantGeneration, wantIngress := "test:fw:2", tt.wantCode == ""
			if wantIngress {
				wantGeneration = "test:fw:3"
			}
			if status.Generation == nil || *status.Generation != wantGeneration ||
				status.LastReconcile == nil || !status.LastReconcile.After(previous) {
				t.Errorf("wrong reconciliation generation or time: generation=%v time=%v", status.Generation, status.LastReconcile)
			}
			if (tt.wantCode == "" && status.LastError != nil) ||
				(tt.wantCode != "" && (status.LastError == nil || *status.LastError != tt.wantCode)) {
				t.Errorf("last reconciliation diagnostic = %v, want %q", status.LastError, tt.wantCode)
			}
			if d.ingressInstalled != wantIngress || d.planPending == wantIngress || d.planOn == tt.canceled || d.fakeIP.Load() != nil {
				t.Errorf("installation lifecycle: ingress=%t pending=%t on=%t active FakeIP=%t",
					d.ingressInstalled, d.planPending, d.planOn, d.fakeIP.Load() != nil)
			}
			_, ingress, published, _ := d.AppliedIngress()
			if published != (wantIngress && !tt.fakeIP) || (published && !slices.Equal(ingress.Interfaces, []string{"br-lan"})) {
				t.Errorf("applied ingress = %+v, published=%t", ingress, published)
			}
		})
	}
}
