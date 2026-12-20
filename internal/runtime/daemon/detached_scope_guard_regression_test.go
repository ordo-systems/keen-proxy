package daemon

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/stretchr/testify/assert"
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
					assert.ErrorIs(t, cmdCtx.Err(), context.Canceled, "guard operation left its context live")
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
