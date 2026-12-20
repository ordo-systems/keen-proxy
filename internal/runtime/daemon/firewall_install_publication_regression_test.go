package daemon

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
					assert.ErrorIs(t, nativeCtx.Err(), context.Canceled, "native install did not cancel its own budget at return")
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
