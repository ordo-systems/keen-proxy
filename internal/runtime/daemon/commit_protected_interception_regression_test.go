package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type protectedInterceptionCallerKey struct{}

func TestCommitProtectedInterceptionRegression(t *testing.T) {
	// With no PATH entries and a bare fake name, the legacy compatibility
	// check cannot look at any files or locate a real executable.
	t.Setenv("PATH", "")
	const (
		redirect, tproxy = model.InterceptRedirect, model.InterceptTProxy
		legacy, nft      = model.FirewallBackendIPTables, model.FirewallBackendNFTables
	)
	rejected, cleanupRejected := errors.New("private commit failure"), errors.New("private cleanup failure")
	oldRoute := netfilter.TProxyRoute{Mark: 0x2000, Table: 101}
	newRoute := netfilter.TProxyRoute{Mark: 0x2000, Table: 102}
	for _, tt := range []struct {
		name                string
		oldBackend, backend string
		oldMode, mode       model.InterceptMode
		initialLease        bool
		table               int
		starting, blocked   bool
		canceled            bool
		scope, ownedScope   bool
		fakeIP, noIngress   bool
		fail, failCleanup   string
		reason, lastError   string
		cause, sentinel     error
		wantOps, wantState  string
		published           bool
		wantLease           netfilter.TProxyRoute
		leasePending        bool
	}{
		{name: "first legacy tproxy acquires before writing", backend: legacy, mode: tproxy, table: 102,
			wantOps: "acquire write", wantState: "owned ready", published: true, wantLease: newRoute},
		{name: "legacy refresh keeps its route", oldBackend: legacy, oldMode: tproxy, backend: legacy, mode: tproxy, initialLease: true,
			wantOps: "write", wantState: "owned ready", published: true, wantLease: oldRoute},
		{name: "legacy mode switch removes hooks before releasing route", oldBackend: legacy, oldMode: tproxy, backend: legacy, mode: redirect, initialLease: true,
			wantOps: "remove release write", wantState: "owned ready", published: true},
		{name: "prior removal failure retains rollback ownership", oldBackend: nft, oldMode: tproxy, backend: legacy, mode: redirect, initialLease: true,
			fail: "remove", cause: rejected, reason: "remove previous interception",
			wantOps: "remove", wantState: "owned detaching", wantLease: oldRoute},
		{name: "legacy to native checks residual jumps before lease and install", oldBackend: legacy, oldMode: redirect, backend: nft, mode: tproxy, table: 102,
			wantOps: "remove compat acquire check-route write verify", wantState: "owned ready", published: true, wantLease: newRoute},
		{name: "compatibility failure stops before releasing the old route", oldBackend: legacy, oldMode: tproxy, backend: nft, mode: redirect, initialLease: true,
			fail: "compat", cause: rejected, reason: "detach residual legacy interception rules",
			wantOps: "remove compat", wantLease: oldRoute},
		{name: "native startup already checked compatibility", backend: nft, mode: redirect, starting: true,
			wantOps: "write verify", wantState: "owned ready", published: true},
		{name: "native refresh keeps both table and lease", oldBackend: nft, oldMode: tproxy, backend: nft, mode: tproxy, initialLease: true,
			wantOps: "check-route write verify", wantState: "owned ready", published: true, wantLease: oldRoute},
		{name: "native routing table change detaches before replacing its lease", oldBackend: nft, oldMode: tproxy, backend: nft, mode: tproxy, initialLease: true, table: 102,
			wantOps: "remove release acquire check-route write verify", wantState: "owned ready", published: true, wantLease: newRoute},
		{name: "native refresh without owned lease does not detach", oldBackend: nft, oldMode: tproxy, backend: nft, mode: tproxy, table: 102,
			wantOps: "acquire check-route write verify", wantState: "owned ready", published: true, wantLease: newRoute},
		{name: "failed early release preserves the lease for rollback", oldBackend: nft, oldMode: tproxy, backend: legacy, mode: redirect, initialLease: true,
			fail: "release", cause: rejected, reason: "release previous TPROXY policy route", lastError: "route_cleanup_failed",
			wantOps: "remove release", wantLease: oldRoute, leasePending: true},
		{name: "failed acquisition does not publish candidate", oldBackend: legacy, oldMode: redirect, backend: legacy, mode: tproxy, table: 102,
			fail: "acquire", cause: rejected, sentinel: errPolicyRouteAcquisition, reason: "acquire TPROXY policy route", wantOps: "remove acquire"},
		{name: "native downgrade releases only after verified replacement", oldBackend: nft, oldMode: tproxy, backend: nft, mode: redirect, initialLease: true,
			wantOps: "write verify release", wantState: "owned ready", published: true},
		{name: "native commit failure retains the old table and lease", oldBackend: nft, oldMode: tproxy, backend: nft, mode: redirect, initialLease: true,
			fail: "write", cause: rejected, sentinel: errInstallInterception, reason: "interception rules", lastError: "apply_failed",
			wantOps: "write", wantState: "owned pending", published: true, wantLease: oldRoute},
		{name: "native canceled before firewall commit keeps the old table and lease", oldBackend: nft, oldMode: tproxy, backend: nft, mode: redirect, initialLease: true,
			canceled: true, cause: context.Canceled, sentinel: errInstallInterception, reason: "interception rules: canceled", lastError: "apply_failed",
			wantState: "owned pending", published: true, wantLease: oldRoute},
		{name: "native verification failure must not release prior lease", oldBackend: nft, oldMode: tproxy, backend: nft, mode: redirect, initialLease: true,
			fail: "verify", sentinel: errInstallInterception, reason: "interception rules", lastError: "verify_failed",
			wantOps: "write verify", wantState: "owned pending", published: true, wantLease: oldRoute},
		{name: "failed late release leaves replacement installed", oldBackend: nft, oldMode: tproxy, backend: nft, mode: redirect, initialLease: true,
			fail: "release", cause: rejected, reason: "release previous TPROXY policy route", lastError: "route_cleanup_failed",
			wantOps: "write verify release", wantState: "owned ready", published: true, wantLease: oldRoute, leasePending: true},
		{name: "legacy failed write is cleaned with independent cancellation budget", oldBackend: nft, oldMode: redirect, backend: legacy, mode: redirect,
			fail: "cancel write", cause: context.Canceled, sentinel: errInstallInterception, reason: "interception rules: iptables-restore failed", lastError: "apply_failed",
			wantOps: "remove write cleanup flush", wantState: "pending", published: true},
		{name: "failed legacy cleanup is joined and remains owned", backend: legacy, mode: redirect,
			fail: "write", failCleanup: "cleanup", cause: rejected, sentinel: errInstallInterception, reason: "interception rules: iptables-restore failed", lastError: "apply_failed",
			wantOps: "write cleanup", wantState: "owned pending detaching", published: true},
		{name: "startup recovery owns failed legacy rules", backend: legacy, mode: redirect, blocked: true,
			fail: "write", cause: rejected, sentinel: errInstallInterception, reason: "interception rules: iptables-restore failed", lastError: "apply_failed",
			wantOps: "write", wantState: "owned pending", published: true},
		{name: "candidate scope suppresses unscoped cleanup", backend: legacy, mode: redirect, scope: true,
			fail: "write", cause: rejected, sentinel: errInstallInterception, reason: "interception rules: iptables-restore failed", lastError: "apply_failed",
			wantOps: "write", wantState: "owned pending", published: true},
		{name: "possible residual scope suppresses unscoped cleanup", backend: legacy, mode: redirect, ownedScope: true,
			fail: "write", cause: rejected, sentinel: errInstallInterception, reason: "interception rules: iptables-restore failed", lastError: "apply_failed",
			wantOps: "write", wantState: "owned pending", published: true},
		{name: "failed empty FakeIP plan detaches while keeping guard", oldBackend: legacy, oldMode: redirect, backend: legacy, mode: redirect, fakeIP: true, noIngress: true,
			fail: "cancel write", cause: context.Canceled, sentinel: errInstallInterception, reason: "interception rules: iptables-restore failed", lastError: "apply_failed",
			wantOps: "write guard cleanup", wantState: "pending fenced", published: true},
		{name: "failed empty FakeIP detach joins cleanup error", oldBackend: legacy, oldMode: redirect, backend: legacy, mode: redirect, fakeIP: true, noIngress: true,
			fail: "write", failCleanup: "cleanup", cause: rejected, sentinel: errInstallInterception, reason: "interception rules: iptables-restore failed", lastError: "apply_failed",
			wantOps: "write guard cleanup", wantState: "owned pending detaching fenced", published: true},
		{name: "address book failure requires dependency recovery instead of firewall cleanup", backend: legacy, mode: redirect, fakeIP: true,
			cause: engine.ErrFakeIPStore, reason: "provision FakeIP address book", lastError: "apply_failed",
			wantOps: "write verify", wantState: "owned pending dependencies", published: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.WithValue(t.Context(), protectedInterceptionCallerKey{}, true))
			defer cancel()
			if tt.canceled {
				cancel()
			}
			mark := oldRoute.Mark
			table := tt.table
			if table == 0 {
				table = oldRoute.Table
			}
			cfg := &model.Config{Intercept: model.Intercept{Mode: tt.mode, FWMark: mark, RouteTable: table}}
			prior := netfilter.Plan{Backend: tt.oldBackend, Mode: tt.oldMode, DNSPort: 5353}
			next := netfilter.Plan{Backend: tt.backend, Mode: tt.mode, FWMark: mark, UDPPort: 19081, TCPPort: 19080,
				DNSPort: 1053, Interfaces: []string{"br-lan"}, FakeIP: tt.fakeIP}
			if tt.noIngress {
				next.Interfaces = nil
			}
			if tt.scope {
				next.OpenWrtScope = &netfilter.OpenWrtScopePlan{Ingress: "scope-test"}
			}
			priorTopology := topology.Topology{PrimaryIfIndex: 2, ScopeIfIndex: 3}
			nextTopology := topology.Topology{PrimaryIfIndex: 20, ScopeIfIndex: 30}
			rollback := &model.Config{}
			rollbackIngress := []string{"previous-lan"}
			d := &Daemon{
				cfg: cfg,
				interceptionRuntime: interceptionRuntime{
					plan:              prior,
					topology:          priorTopology,
					scopeBoundIfIndex: 3,
					planOn:            tt.oldMode != "",
					ingressInstalled:  tt.oldMode != "",
					scopeMayExist:     tt.ownedScope,
				},
				apply: applyRuntime{
					rollbackPending:      rollback,
					rollbackIngress:      rollbackIngress,
					startingInterception: tt.starting,
				},
			}
			if tt.blocked {
				d.apply.startupBlocked = make(chan struct{})
			}
			if tt.fakeIP && !tt.noIngress {
				// Neither placeholder has bound sockets or an active core.
				d.dns, d.dnsBoundIfIndex = &dnsfront.Server{}, 20
			}
			var ops []string
			operation := func(op string) error {
				ops = append(ops, op)
				switch op {
				case tt.fail, tt.failCleanup:
					if op == tt.failCleanup {
						return cleanupRejected
					}
					return rejected
				case "write":
					if tt.fail == "cancel write" {
						cancel()
						return ctx.Err()
					}
				}
				return nil
			}
			held := netfilter.TProxyRoute{}
			release := func() error {
				if err := operation("release"); err != nil {
					return err
				}
				held = netfilter.TProxyRoute{}
				return nil
			}
			if tt.initialLease {
				d.route, d.routeRelease, held = oldRoute, release, oldRoute
			}
			d.acquireTProxyRoute = func(route netfilter.TProxyRoute) (func() error, error) {
				assert.Equal(t, netfilter.TProxyRoute{Mark: mark, Table: table}, route, "acquire route with existing lease %v", held)
				assert.Equal(t, netfilter.TProxyRoute{}, held, "acquire route %v with existing lease", route)
				if err := operation("acquire"); err != nil {
					return nil, err
				}
				held = route
				return release, nil
			}
			d.checkTProxyRoute = func(route netfilter.TProxyRoute) (bool, error) {
				if err := operation("check-route"); err != nil {
					return false, err
				}
				return held == route, nil
			}
			tableInstalled := tt.oldBackend == nft
			absentJump := &exec.ExitError{Stderr: []byte("Bad rule (does a matching rule exist in that chain?)")}
			published := func() bool { return d.plan.DNSPort == 1053 }
			write := func(callCtx context.Context) error {
				assert.True(t, published(), "firewall write reached the runner before candidate state took ownership")
				assert.Equal(t, 30, d.scopeBoundIfIndex, "firewall write reached the runner before candidate state took ownership")
				assert.Nil(t, d.apply.rollbackPending, "firewall write reached the runner before candidate state took ownership")
				assert.Nil(t, d.apply.rollbackIngress, "firewall write reached the runner before candidate state took ownership")
				assert.Equal(t, true, callCtx.Value(protectedInterceptionCallerKey{}), "firewall write lost caller context")
				return operation("write")
			}
			checkCleanupContext := func(cleanup context.Context) {
				t.Helper()
				_, ok := cleanup.Deadline()
				assert.True(t, ok, "cleanup did not get a fresh bounded context")
				assert.NoError(t, cleanup.Err(), "cleanup did not get a fresh bounded context")
				assert.Nil(t, cleanup.Value(protectedInterceptionCallerKey{}), "cleanup did not get a fresh bounded context")
			}
			var removing, flushing, verified bool
			runner := firewallPlanRunner{
				run: func(callCtx context.Context, input, name string, args ...string) error {
					switch {
					case name == "nft" && slices.Equal(args, []string{"-f", "-"}):
						if input == "delete table ip handle 42\n" {
							checkCleanupContext(callCtx)
							if err := operation("remove"); err != nil {
								return err
							}
							tableInstalled = false
							return nil
						}
						if !assert.Contains(t, input, "create table ip keenproxy ", "unexpected fake native batch") {
							return rejected
						}
						assert.Equal(t, tableInstalled, strings.HasPrefix(input, "delete table ip handle 42\n"), "atomic replacement delete with prior table present = %t", tableInstalled)
						if err := write(callCtx); err != nil {
							return err
						}
						tableInstalled = true
						return nil
					case name == "nft" && slices.Equal(args, []string{"-c", "-f", "-"}):
						return nil
					case name == "fake-restore" && slices.Contains(args, "--test"):
						return nil
					case name == "fake-restore":
						return write(callCtx)
					case name == "fake-iptables" && slices.Contains(args, "-C"):
						if tt.noIngress && slices.Contains(args, "REJECT") {
							return operation("guard")
						}
						if tt.fakeIP && !tt.noIngress && slices.Contains(args, "REJECT") && !verified {
							verified = true
							return operation("verify")
						}
						return nil
					case name == "fake-iptables" && slices.Contains(args, "-D"):
						checkCleanupContext(callCtx)
						if tt.noIngress {
							assert.NotContains(t, args, netfilter.ChainQUIC, "FakeIP cleanup removed the pool guard jump")
						}
						if !removing {
							removing = true
							op := "remove"
							if published() {
								op = "cleanup"
							}
							if err := operation(op); err != nil {
								return err
							}
						}
						return absentJump
					case name == "fake-iptables" && slices.Contains(args, "-F"):
						if !flushing {
							flushing = true
							// Prior removal already has a distinct trace entry.
							if published() {
								return operation("flush")
							}
						}
						return nil
					case name == "fake-iptables" && slices.Contains(args, "-X"):
						return nil
					default:
						assert.Failf(t, "unexpected fake firewall call", "%s %v", name, args)
						return rejected
					}
				},
				capture: func(_ context.Context, name string, args ...string) ([]byte, error) {
					switch {
					case name == "nft" && slices.Equal(args, []string{"-j", "-a", "list", "tables"}):
						if !published() && tt.oldBackend != nft {
							if err := operation("compat"); err != nil {
								return nil, err
							}
						}
						tables := `{"table":{"family":"inet","name":"fw4","handle":1}}`
						if tableInstalled {
							tables += `,{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"keenproxy-managed-v1"}}`
						}
						return []byte(`{"nftables":[` + tables + `]}`), nil
					case name == "nft" && slices.Equal(args, []string{"-j", "-a", "-s", "list", "table", "ip", "keenproxy"}):
						if err := operation("verify"); err != nil {
							return nil, err
						}
						hooks := nftLifecycleInstalled
						if tt.mode == tproxy {
							hooks = strings.TrimSuffix(hooks, "]}") + `,{"chain":{"family":"ip","table":"keenproxy","name":"udp_tproxy","type":"filter","hook":"prerouting","prio":-97,"policy":"accept","handle":11}}]}`
						}
						return []byte(hooks), nil
					default:
						assert.Failf(t, "unexpected fake firewall query", "%s %v", name, args)
						return nil, rejected
					}
				},
			}
			d.opt.Firewall = &netfilter.Firewall{Run: runner, IPTables: "fake-iptables", Restore: "fake-restore"}

			// Snapshot mutable fixture values, but keep the rollback config's pointer identity.
			wantPlan, wantTopology, wantRollback, wantIngress := prior, priorTopology, rollback, slices.Clone(rollbackIngress)
			if tt.published {
				wantPlan, wantTopology, wantRollback, wantIngress = next, nextTopology, nil, nil
				wantPlan.Interfaces = slices.Clone(next.Interfaces)
				if tt.scope {
					wantPlan.OpenWrtScope = &netfilter.OpenWrtScopePlan{Ingress: "scope-test"}
				}
			}
			var logs bytes.Buffer
			timing := startupTiming{log: slog.New(slog.NewJSONHandler(&logs, nil))}
			d.mu.Lock()
			err := d.commitProtectedInterceptionLocked(ctx, cfg, nextTopology, next, timing)
			d.mu.Unlock()

			if tt.reason != "" {
				assert.Error(t, err, "want reason %q", tt.reason)
			} else {
				assert.NoError(t, err)
			}
			if tt.cause != nil {
				assert.ErrorIs(t, err, tt.cause)
			}
			if errors.Is(tt.sentinel, errInstallInterception) {
				assert.ErrorIs(t, err, errInstallInterception)
			} else {
				assert.NotErrorIs(t, err, errInstallInterception)
			}
			if errors.Is(tt.sentinel, errPolicyRouteAcquisition) {
				assert.ErrorIs(t, err, errPolicyRouteAcquisition)
			} else {
				assert.NotErrorIs(t, err, errPolicyRouteAcquisition)
			}
			if tt.failCleanup != "" {
				assert.ErrorIs(t, err, cleanupRejected)
			} else {
				assert.NotErrorIs(t, err, cleanupRejected)
			}
			if err != nil {
				got, want := configFailureReason(err), tt.reason
				if errors.Is(tt.cause, engine.ErrFakeIPStore) {
					// Both the explicit stage and the safe public reason survive.
					assert.Equal(t, want, configFailureStage(err), "failure stage")
					want = "FakeIP address book unavailable"
				}
				assert.Equal(t, want, got, "safe failure reason")
			}
			assert.Equal(t, tt.wantOps, strings.Join(ops, " "), "operations")
			assert.Equal(t, tt.wantLease, held, "route ownership kernel")
			if tt.wantLease != (netfilter.TProxyRoute{}) {
				assert.NotNil(t, d.routeRelease, "route ownership held")
				assert.Equal(t, tt.wantLease, d.route, "route ownership daemon")
			} else {
				assert.Nil(t, d.routeRelease, "route ownership held")
			}
			assert.Equal(t, tt.leasePending, d.routeReleasePending, "route ownership pending")
			assert.Equal(t, wantPlan, d.plan, "plan ownership did not match publication=%t", tt.published)
			assert.Equal(t, wantTopology, d.topology, "topology ownership did not match publication=%t", tt.published)
			assert.Equal(t, wantTopology.ScopeIfIndex, d.scopeBoundIfIndex, "scope ownership did not match publication=%t", tt.published)
			if wantRollback == nil {
				assert.Nil(t, d.apply.rollbackPending, "rollback ownership did not match publication=%t", tt.published)
			} else {
				assert.Same(t, wantRollback, d.apply.rollbackPending, "rollback ownership did not match publication=%t", tt.published)
			}
			assert.Equal(t, wantIngress, d.apply.rollbackIngress, "rollback ingress ownership did not match publication=%t", tt.published)
			var state []string
			for _, flag := range []struct {
				name string
				on   bool
			}{
				{"owned", d.planOn}, {"ready", d.ingressInstalled}, {"pending", d.planPending},
				{"detaching", d.planDetachPending}, {"fenced", d.dnsResumeAfterFirewall}, {"dependencies", d.dependenciesPending},
			} {
				if flag.on {
					state = append(state, flag.name)
				}
			}
			assert.Equal(t, tt.wantState, strings.Join(state, " "), "firewall state")
			assert.Equal(t, tt.lastError, d.firewallRun.lastError, "firewall diagnostic")
			var wantPhases []string
			for _, op := range strings.Fields(tt.wantOps) {
				if op == "acquire" {
					wantPhases = append(wantPhases, "TPROXY policy route", "TPROXY policy route")
				}
			}
			if tt.published {
				wantPhases = append(wantPhases, "firewall", "firewall")
			}
			assertProtectedInterceptionTiming(t, logs.Bytes(), wantPhases, tt.fail == "acquire", !strings.Contains(tt.wantState, "ready"))
		})
	}
}

// Check phase order and outcome, not the incidental duration measurements.
func assertProtectedInterceptionTiming(t *testing.T, data []byte, want []string, routeFailed, firewallFailed bool) {
	t.Helper()
	var got []string
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var event struct {
			Phase string `json:"phase"`
			OK    *bool  `json:"ok"`
		}
		require.NoError(t, json.Unmarshal(line, &event), "invalid startup timing")
		if len(got)%2 == 0 {
			assert.Nil(t, event.OK, "startup phase finished before it started")
		} else {
			failed := (event.Phase == "firewall" && firewallFailed) || (event.Phase == "TPROXY policy route" && routeFailed)
			if assert.NotNil(t, event.OK, "startup phase %q has wrong finished status", event.Phase) {
				assert.Equal(t, !failed, *event.OK, "startup phase %q has wrong finished status", event.Phase)
			}
		}
		got = append(got, event.Phase)
	}
	assert.Equal(t, want, got, "startup phases")
}
