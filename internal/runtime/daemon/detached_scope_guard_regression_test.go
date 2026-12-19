package daemon

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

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
					if name != "nft" || !slices.Equal(args, []string{"-j", "list", "table", "ip", "keenproxy_scope"}) {
						t.Errorf("unexpected scope inspection: %s %v", name, args)
					}
					inspection = cmdCtx
					deadline, ok := cmdCtx.Deadline()
					if !ok || deadline.After(time.Now().Add(time.Second)) || !deadline.After(start) {
						t.Errorf("scope inspection is not bounded by the detach budget: %v", deadline)
					}
					inspectDeadline = deadline
					if tt.cancel {
						cancel(interrupted)
					}
					return []byte(dump), tt.inspectErr
				},
				run: func(cmdCtx context.Context, input, name string, args ...string) error {
					actions = append(actions, "replace")
					replacement = cmdCtx
					if deadline, ok := cmdCtx.Deadline(); !ok || !deadline.Equal(inspectDeadline) {
						t.Errorf("replacement did not share the inspection's detach budget: %v, inspection %v", deadline, inspectDeadline)
					}
					if name != "nft" || !slices.Equal(args, []string{"-f", "-"}) ||
						!strings.Contains(input, "table ip keenproxy_scope {") ||
						strings.Contains(input, "candidate") || strings.Contains(input, "tproxy to") || strings.Contains(input, "dnat to") {
						t.Errorf("expected a guard-only replacement for the installed scope, got %s %v:\n%s", name, args, input)
					}
					for _, rule := range []string{
						`iifname "previous" meta l4proto { tcp, udp } th dport 53 drop`,
						`iifname "previous" ip daddr { 10.77.0.80/32 } tcp dport != 53 fib daddr type unicast drop`,
						`ip daddr 192.0.2.5 meta l4proto { tcp, udp } th dport 15354 drop`,
						`iifname "previous" fib daddr type local tcp dport 18082 drop`,
					} {
						if !strings.Contains(input, rule) {
							t.Errorf("replacement does not fence %q:\n%s", rule, input)
						}
					}
					if tt.cancel {
						if !errors.Is(context.Cause(cmdCtx), interrupted) {
							t.Error("replacement did not observe parent cancellation")
						}
						return cmdCtx.Err()
					}
					return tt.replaceErr
				},
			}

			ready := d.ensureDetachedScopeGuard(ctx)
			if ready != tt.wantReady || !slices.Equal(actions, tt.wantActions) {
				t.Errorf("guard ready=%t, actions=%v; want ready=%t, actions=%v", ready, actions, tt.wantReady, tt.wantActions)
			}
			for _, cmdCtx := range []context.Context{inspection, replacement} {
				if cmdCtx != nil && !errors.Is(cmdCtx.Err(), context.Canceled) {
					t.Errorf("guard operation left its context live: %v", cmdCtx.Err())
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
					t.Errorf("exempt plan inspected the scope: %s %v", name, args)
					return nil, unexpected
				},
				run: func(_ context.Context, _ string, name string, args ...string) error {
					t.Errorf("exempt plan wrote to the scope: %s %v", name, args)
					return unexpected
				},
			}
			if !d.ensureDetachedScopeGuard(t.Context()) {
				t.Error("exempt plan was blocked waiting for a detached scope guard")
			}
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
				if name != "nft" || !slices.Equal(args, []string{"-f", "-"}) ||
					!strings.Contains(input, `iifname "candidate"`) || !d.scopeMayExist {
					t.Errorf("candidate scope must be owned before the guard write, got %s %v:\n%s", name, args, input)
				}
				return rejected
			}}

			if err := d.installFirewall(t.Context()); !errors.Is(err, rejected) || calls != 1 {
				t.Errorf("install error=%v, commands=%d; want one rejected candidate guard write", err, calls)
			}
			assertDetachedScopeGuardState(t, d, true)
			status := d.FirewallStatus(t.Context())
			if status.State != "incomplete" || status.LastError == nil || *status.LastError != "apply_failed" || status.Generation != nil {
				t.Errorf("rejected install should report an incomplete apply without a new generation: %+v", status)
			}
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
	if !d.scopeMayExist || scope == nil || scope.Ingress != "previous" || d.plan.OpenWrtScope == nil || d.plan.OpenWrtScope.Ingress != "candidate" {
		t.Errorf("guard operation changed ownership or the candidate: owned=%t installed=%+v candidate=%+v", d.scopeMayExist, scope, d.plan.OpenWrtScope)
	}
	if d.planPending != wantPending || d.planOn || d.planDetachPending || d.ingressInstalled {
		t.Errorf("guard operation changed detach state: pending=%t (want %t), installed=%t, detaching=%t, ingress=%t",
			d.planPending, wantPending, d.planOn, d.planDetachPending, d.ingressInstalled)
	}
	if status := d.Status(t.Context()); status.Firewall || status.OpenWrtScope != "unavailable" || status.Restored != 0 {
		t.Errorf("guard operation advertised active interception or a full restore: %+v", status)
	}
	if _, _, known, _ := d.AppliedIngress(); known {
		t.Error("detached guard operation published applied ingress")
	}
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
