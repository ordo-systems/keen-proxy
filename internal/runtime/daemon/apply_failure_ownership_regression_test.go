package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
)

func newApplyFailureFixture(cfg *model.Config) *Daemon {
	d := &Daemon{
		cfg: cfg,
		log: slog.New(slog.DiscardHandler),
		journals: journal.Set{
			journal.Audit: journal.New(journal.Options{Memory: 10}),
		},
	}
	d.live.Store(cfg)
	return d
}

func applyFailureFixtureAudit(t *testing.T, d *Daemon, action, details string) {
	t.Helper()
	got := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	if len(got) != 1 || got[0].Actor != "fixture" || got[0].Action != action ||
		got[0].Target != "config" || got[0].Result != "error" || got[0].Details != details {
		t.Fatalf("audit = %+v, want one attributed %q: %q", got, action, details)
	}
}

func TestApplyConfigFailureOwnershipRegression(t *testing.T) {
	actor := WithActor(t.Context(), Actor{Who: "fixture", From: "192.0.2.21"})
	run := func(d *Daemon, ctx context.Context, cfg *model.Config, save bool) error {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.applyConfigLocked(ctx, cfg, save)
	}
	t.Run("stopping takes precedence over request cancellation", func(t *testing.T) {
		canceled, cancel := context.WithCancel(actor)
		cancel()
		for _, tc := range []struct {
			name   string
			closed bool
			runCtx context.Context
			want   error
		}{
			{"request only", false, nil, context.Canceled},
			{"closed", true, nil, errDaemonStopping},
			{"daemon context finished", false, canceled, errDaemonStopping},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := &model.Config{Revision: "retained"}
				d := newApplyFailureFixture(cfg)
				d.closed, d.runCtx = tc.closed, tc.runCtx
				calls := 0
				d.readTopology = func(*model.Config) (topology.Topology, error) {
					calls++
					return topology.Topology{}, errors.New("unexpected topology read")
				}
				err := run(d, canceled, cfg, true)
				if !errors.Is(err, tc.want) || calls != 0 || d.live.Load() != cfg ||
					len(d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries) != 0 {
					t.Fatalf("admission = %v, topology reads = %d, want %v without runtime effects", err, calls, tc.want)
				}
			})
		}
	})
	t.Run("topology failure cannot restamp the published snapshot", func(t *testing.T) {
		cfg := &model.Config{Revision: "retained", LAN: model.LAN{ConfirmedLANs: map[string]string{"fixture-lan": "existing"}}}
		d := newApplyFailureFixture(cfg)
		d.planPending = true
		topologyErr := errors.New("private topology detail")
		var observed *model.Config
		var candidateStrict bool
		d.readTopology = func(candidate *model.Config) (topology.Topology, error) {
			observed, candidateStrict = candidate, candidate.LAN.StrictIngress
			return topology.Topology{}, topologyErr
		}
		err := run(d, actor, cfg, true)
		if !errors.Is(err, topologyErr) || !errors.Is(err, errProtectionPreflight) ||
			observed == nil || observed == cfg || !candidateStrict || cfg.LAN.StrictIngress ||
			cfg.Revision != "retained" || d.cfg != cfg || d.live.Load() != cfg || !d.planPending || d.apply.rollbackPending != nil {
			t.Fatalf("topology rejection = %v, candidate = %p (strict=%t), retained = %p (strict=%t), planPending=%t",
				err, observed, candidateStrict, cfg, cfg.LAN.StrictIngress, d.planPending)
		}
		applyFailureFixtureAudit(t, d, "Configuration rejected", "prepare runtime topology snapshot (from 192.0.2.21)")
	})
	t.Run("new LAN authority rejects before runtime changes", func(t *testing.T) {
		previous := &model.Config{}
		d := newApplyFailureFixture(previous)
		d.scopeMayExist = true
		candidate := &model.Config{
			LAN:      model.LAN{ConfirmedLANs: map[string]string{"fixture-lan": "stale"}},
			Firewall: model.Firewall{Backend: model.FirewallBackendNFTables},
		}
		d.readTopology = func(*model.Config) (topology.Topology, error) {
			return topology.Topology{Ingress: topology.IngressSelection{Interfaces: []string{"fixture-lan"}},
				LANConfirmationCandidates: map[string]string{"fixture-lan": "current"}}, nil
		}
		const reason = `lan.confirmed_lans: confirmation for "fixture-lan" is no longer current; reload interfaces and confirm again`
		err := run(d, actor, candidate, true)
		if err == nil || err.Error() != reason || d.cfg != previous || d.live.Load() != previous ||
			!d.scopeMayExist || d.apply.rollbackPending != nil {
			t.Fatalf("LAN authority preflight = %v, want %q without scope changes", err, reason)
		}
		applyFailureFixtureAudit(t, d, "Configuration rejected", reason+" (from 192.0.2.21)")
	})
	t.Run("compile rejection restores owned selections", func(t *testing.T) {
		previous := &model.Config{LAN: model.LAN{Interface: "fixture-lan"}}
		d := newApplyFailureFixture(previous)
		d.plan.Interfaces = []string{"fixture-lan"} // no neighbor refresh
		active := map[string]string{"fixture-feed": "old"}
		healthState := map[string]*health{"old": {known: true, ok: true}}
		d.failover.restoreSelectionsLocked(failoverSelectionSnapshot{active: active, health: healthState})
		reads := 0
		d.readTopology = func(*model.Config) (topology.Topology, error) {
			reads++
			if reads != 1 {
				return topology.Topology{}, errors.New("unexpected rollback")
			}
			return topology.Topology{Ingress: topology.IngressSelection{Interfaces: []string{"fixture-lan"}}}, nil
		}
		candidate := *previous
		candidate.Subscriptions = []model.Subscription{{ID: "fixture-feed", Selected: "new", ManualBackups: []string{"reserve"}}}
		candidate.Connections = []model.Connection{{ID: "bad-peer", Type: model.ConnWireGuard, WireGuard: &model.WireGuard{}}}
		const reason = `connection "bad-peer": wireguard peer.endpoint: expected host:port; private_key: must be a 32-byte key in standard base64; peer.public_key: must be a 32-byte key in standard base64; correct the connection and apply`
		err := run(d, actor, &candidate, false)
		var rejected *compile.WireGuardError
		if !errors.As(err, &rejected) || reads != 1 || d.live.Load() != previous || d.cfg != previous ||
			d.failover.activeLocked("fixture-feed") != "old" || d.failover.healthLocked("old") == nil {
			t.Fatalf("compile rejection = %v, topology reads = %d, active = %v, health = %v", err, reads, d.failover.active, d.failover.health)
		}
		active["after"] = "retained"
		healthState["after"] = &health{}
		if d.failover.activeLocked("after") != "retained" || d.failover.healthLocked("after") != healthState["after"] {
			t.Fatal("compile rejection did not restore the original map ownership")
		}
		applyFailureFixtureAudit(t, d, "Configuration rejected", reason+" (from 192.0.2.21)")
	})
}

type applyFailureFixtureRunner func(context.Context, string, string, ...string) error

func (f applyFailureFixtureRunner) Run(ctx context.Context, input, name string, args ...string) error {
	return f(ctx, input, name, args...)
}

func TestRecoverProtectedApplyFailureOwnershipRegression(t *testing.T) {
	run := func(d *Daemon, err error, rollback applyRollbackCheckpoint) (error, *journal.Entry) {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.recoverProtectedApplyFailureLocked(err, rollback, false)
	}
	t.Run("known rejection wins over deferral without rollback", func(t *testing.T) {
		safePeer := &compile.WireGuardError{Connection: "bad-peer", Problems: []string{"peer.endpoint: expected host:port"}}
		for _, tc := range []struct {
			name    string
			reason  string
			failure error
		}{
			{"nft preflight", "native nftables preflight", atConfigStage(errNFTPreflight, "native nftables preflight")},
			{"iptables preflight", "iptables migration preflight", atConfigStage(errIPTablesPreflight, "iptables migration preflight")},
			{"rule budget", compile.ErrIngressRuleBudget.Error(), compile.ErrIngressRuleBudget},
			{"scope topology", compile.ErrOpenWrtScopeTopology.Error(), compile.ErrOpenWrtScopeTopology},
			{"subscription profile", compile.ErrSubscriptionProfile.Error(), compile.ErrSubscriptionProfile},
			{"saved peer rejected", `connection "bad-peer": wireguard peer.endpoint: expected host:port; correct the connection and apply`, safePeer},
		} {
			t.Run(tc.name, func(t *testing.T) {
				prev := &model.Config{}
				d := newApplyFailureFixture(prev)
				calls := 0
				d.readTopology = func(*model.Config) (topology.Topology, error) {
					calls++
					return topology.Topology{}, errors.New("unexpected rollback")
				}
				failure := errors.Join(engine.ErrRestartDeferred, tc.failure, errors.New("private detail"))
				err, entry := run(d, failure, applyRollbackCheckpoint{previous: prev})
				if err != failure || entry == nil || entry.Action != "Configuration rejected" ||
					entry.Details != tc.reason || entry.Target != "config" || entry.Result != "error" ||
					calls != 0 || d.apply.rollbackPending != nil || d.live.Load() != prev || entry.FirewallApply != nil {
					t.Fatalf("rejected failure = %v, entry = %+v, topology calls = %d", err, entry, calls)
				}
			})
		}
	})
	t.Run("pure restart deferral has no audit", func(t *testing.T) {
		prev := &model.Config{}
		d := newApplyFailureFixture(prev)
		calls := 0
		d.readTopology = func(*model.Config) (topology.Topology, error) {
			calls++
			return topology.Topology{}, errors.New("unexpected rollback")
		}
		failure := fmt.Errorf("restart: %w", engine.ErrRestartDeferred)
		err, entry := run(d, failure, applyRollbackCheckpoint{previous: prev})
		if err != failure || entry != nil || calls != 0 || d.apply.rollbackPending != nil {
			t.Fatalf("deferred failure = %v, entry = %+v, topology calls = %d", err, entry, calls)
		}
	})
	t.Run("ordinary failure has no firewall metadata", func(t *testing.T) {
		d := newApplyFailureFixture(nil)
		failure := atConfigStage(errors.New("private listener detail"), "prepare listener")
		err, entry := run(d, failure, applyRollbackCheckpoint{})
		if err != failure || entry == nil || entry.Action != "Configuration apply failed" ||
			entry.Details != "prepare listener" || entry.FirewallApply != nil || d.apply.rollbackPending != nil {
			t.Fatalf("plain failure = %v, entry = %+v; want a failed Apply with no firewall metadata", err, entry)
		}
	})
	for _, livePlan := range []bool{false, true} {
		t.Run(fmt.Sprintf("failed rollback with live plan %t", livePlan), func(t *testing.T) {
			previous := &model.Config{Revision: "previous"}
			draft := &model.Config{Revision: "draft"}
			d := newApplyFailureFixture(draft)
			d.plan = netfilter.Plan{Mode: model.InterceptRedirect, Backend: model.FirewallBackendIPTables, Interfaces: []string{"draft-lan"}}
			d.planOn, d.planPending = livePlan, true
			d.dnsPolicy, d.dnsBoundIfIndex = draft, 7 // policy only: no DNS socket was started
			topologyReads, commands := 0, 0
			d.readTopology = func(cfg *model.Config) (topology.Topology, error) {
				topologyReads++
				if cfg != previous || commands != 0 {
					t.Errorf("rollback read did not use the prior configuration before detaching")
				}
				return topology.Topology{}, errors.New("private rollback detail")
			}
			d.opt.Firewall = &netfilter.Firewall{IPTables: "fixture-firewall", Run: applyFailureFixtureRunner(func(_ context.Context, input, name string, args ...string) error {
				commands++
				if input != "" || name != "fixture-firewall" || len(args) < 4 || args[3] != "-D" {
					t.Errorf("unexpected fake detach request: %s %v", name, args)
				}
				return errors.New("private detach detail")
			})}
			failure := &netfilter.RestoreFailure{Err: errors.New("private restore detail"), ExitCode: 2, Line: 5, Table: "nat"}
			err, entry := run(d, failure, applyRollbackCheckpoint{previous: previous, ingress: []string{"old-lan"}})
			wantError := "configuration could not be applied; rollback failed"
			wantDetails := "apply interception configuration: iptables-restore failed at line 5 (exit 2); rollback also failed: prepare runtime topology snapshot"
			if livePlan {
				wantError += "; interception detach failed"
				wantDetails += "; detach failed: detach interception rules"
			}
			if err == nil || err.Error() != wantError || !errors.Is(err, failure) || entry == nil ||
				entry.Action != "Configuration apply failed" || entry.Target != "config" ||
				entry.Result != "error" || entry.Details != wantDetails || entry.FirewallApply == nil ||
				!reflect.DeepEqual(entry.FirewallApply.Restore, &journal.RestoreDiagnostic{ExitCode: 2, Line: 5, Table: "nat"}) ||
				entry.FirewallApply.RollbackRestore != nil || strings.Contains(entry.Details, "private") {
				t.Fatalf("rollback failure = %v, entry = %+v; want %q, %q and restore metadata", err, entry, wantError, wantDetails)
			}
			wantPlan := netfilter.Plan{Mode: model.InterceptRedirect, Backend: model.FirewallBackendIPTables}
			if topologyReads != 1 || (commands > 0) != livePlan || d.planDetachPending != livePlan ||
				d.planOn != livePlan || d.planPending || d.dnsPolicy != nil || d.dnsBoundIfIndex != 0 ||
				d.cfg != previous || d.live.Load() != previous || d.apply.rollbackPending != previous ||
				!reflect.DeepEqual(d.apply.rollbackIngress, []string{"old-lan"}) || !reflect.DeepEqual(d.plan, wantPlan) {
				t.Fatalf("unsafe rollback state: reads=%d detachCalls=%d plan=%+v pending=%t detachPending=%t rollbackIngress=%v dns=%v",
					topologyReads, commands, d.plan, d.planPending, d.planDetachPending, d.apply.rollbackIngress, d.dnsPolicy != nil)
			}
		})
	}
}
