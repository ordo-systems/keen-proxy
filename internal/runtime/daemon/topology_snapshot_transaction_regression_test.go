package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
