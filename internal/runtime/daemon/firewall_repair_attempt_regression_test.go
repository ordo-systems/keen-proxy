package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

type repairAttemptExitOne struct{}

func (repairAttemptExitOne) Error() string { return "synthetic jump failure" }
func (repairAttemptExitOne) ExitCode() int { return 1 }

func TestFirewallRepairAttemptRegression(t *testing.T) {
	const (
		guard = "check pool guard"
		write = "write plan"
		check = "verify plan"
		route = "check route"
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
				if d.clientFakeIP(peer).Address == nil {
					t.Fatal("preexisting FakeIP policy is not visible to the reader")
				}
			}

			var calls []string
			var written, applyJumpChecked, verificationFailed, poolVerified bool
			unexpected := errors.New("unexpected synthetic firewall operation")
			d.checkTProxyRoute = func(r netfilter.TProxyRoute) (bool, error) {
				calls = append(calls, route)
				if tt.failure != "route" || r.Mark != 0x100 || r.Table != 123 {
					t.Errorf("unexpected route inspection: %+v", r)
					return false, unexpected
				}
				return false, errors.Join(
					&netfilter.RestoreFailure{Wait: true, ExitCode: 2, Line: 7, Table: "nat", Operation: "append_rule", Chain: "SYNTHETIC", Target: "RETURN", Err: errors.New("synthetic route detail")},
					&netfilter.JumpInsertFailure{Jump: netfilter.Jump{Table: "filter", From: "FORWARD", To: "SYNTHETIC"}, ExitCode: 5, Reason: "synthetic_route_detail", Err: errors.New("synthetic jump detail")},
				)
			}
			d.acquireTProxyRoute = func(netfilter.TProxyRoute) (func() error, error) {
				t.Error("attempted to acquire a route after failed inspection")
				return nil, unexpected
			}
			d.opt.Firewall = &netfilter.Firewall{IPTables: "fake-iptables", Restore: "fake-restore", Run: firewallPlanRunner{
				run: func(gotCtx context.Context, input, name string, args ...string) error {
					if gotCtx != ctx {
						t.Error("firewall operation did not retain the attempt context")
					}
					switch {
					case name == "nft" && slices.Equal(args, []string{"-c", "-f", "-"}):
						calls = append(calls, dry)
						return nil
					case name == "fake-restore", name == "nft" && slices.Equal(args, []string{"-f", "-"}):
						calls = append(calls, write)
						written = true
						if input == "" || d.ingressInstalled || !d.planOn {
							t.Error("rules reached the writer without taking cleanup ownership and withdrawing ingress")
						}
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
								if <-done {
									t.Error("DNS still sees the previous FakeIP policy during verification")
								}
								return gotCtx.Err()
							}
						}
						return nil
					case name == "fake-iptables" && len(args) >= 8 && args[3] == "-I" && args[7] == "KEENPROXY_TCP":
						return repairAttemptExitOne{}
					}
					t.Errorf("unexpected fake write or probe: %s %v", name, args)
					return unexpected
				},
				capture: func(gotCtx context.Context, name string, args ...string) ([]byte, error) {
					if gotCtx != ctx || name != "nft" || !slices.Equal(args, []string{"-j", "-a", "list", "tables"}) {
						t.Errorf("unexpected fake inventory: %s %v", name, args)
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
			if !slices.Equal(calls, tt.calls) {
				t.Errorf("attempt sequence = %v, want %v", calls, tt.calls)
			}
			want := tt.want
			want.Trigger, want.Before = "watchdog", before
			if tt.failure == "route" {
				want.ApplyError = "acquire TPROXY policy route: synthetic route detail\nsynthetic jump detail"
			}
			if tt.failure == "unsupported" {
				if event.After == nil || event.After.Error == "" {
					t.Error("unsupported verification omitted the raw observation before outer recovery accounting")
				} else {
					after := *event.After
					after.Error = ""
					event.After = &after
				}
			}
			if event.Before != before || before.Reason != "original observation" || !reflect.DeepEqual(event, want) {
				t.Errorf("attempt outcome=%q error=%q after=%+v insert=%+v restore=%+v, want %q %q %+v %+v %+v",
					event.Outcome, event.ApplyError, event.After, event.Insert, event.Restore,
					want.Outcome, want.ApplyError, want.After, want.Insert, want.Restore)
			}
			if d.planPending != tt.pending || d.planOn != tt.owned || d.ingressInstalled != tt.publishedBeforeInstall ||
				d.dnsResumeAfterFirewall != (tt.recovering || tt.noIngress) || d.fakeIP.Load() != nil {
				t.Errorf("unexpected post-attempt ownership or DNS state: pending=%t on=%t ingress=%t fenced=%t fakeIP=%t",
					d.planPending, d.planOn, d.ingressInstalled, d.dnsResumeAfterFirewall, d.fakeIP.Load() != nil)
			}
		})
	}
}
