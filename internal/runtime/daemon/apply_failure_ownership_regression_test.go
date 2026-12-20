package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	require.Len(t, got, 1, "audit = %+v, want one attributed %q: %q", got, action, details)
	require.Equal(t, "fixture", got[0].Actor, "audit = %+v", got)
	require.Equal(t, action, got[0].Action, "audit = %+v", got)
	require.Equal(t, "config", got[0].Target, "audit = %+v", got)
	require.Equal(t, "error", got[0].Result, "audit = %+v", got)
	require.Equal(t, details, got[0].Details, "audit = %+v", got)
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
				require.ErrorIs(t, err, tc.want)
				require.Zero(t, calls, "want no topology reads")
				require.Same(t, cfg, d.live.Load())
				require.Empty(t, d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries)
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
		require.ErrorIs(t, err, topologyErr)
		require.ErrorIs(t, err, errProtectionPreflight)
		require.NotNil(t, observed)
		require.NotSame(t, cfg, observed)
		require.True(t, candidateStrict)
		require.False(t, cfg.LAN.StrictIngress)
		require.Equal(t, "retained", cfg.Revision)
		require.Same(t, cfg, d.cfg)
		require.Same(t, cfg, d.live.Load())
		require.True(t, d.planPending)
		require.Nil(t, d.apply.rollbackPending)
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
		require.EqualError(t, err, reason)
		require.Same(t, previous, d.cfg)
		require.Same(t, previous, d.live.Load())
		require.True(t, d.scopeMayExist)
		require.Nil(t, d.apply.rollbackPending)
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
		require.ErrorAs(t, err, &rejected)
		require.Equal(t, 1, reads)
		require.Same(t, previous, d.live.Load())
		require.Same(t, previous, d.cfg)
		require.Equal(t, "old", d.failover.activeLocked("fixture-feed"))
		require.NotNil(t, d.failover.healthLocked("old"))
		active["after"] = "retained"
		healthState["after"] = &health{}
		require.Equal(t, "retained", d.failover.activeLocked("after"), "compile rejection did not restore the original map ownership")
		require.Same(t, healthState["after"], d.failover.healthLocked("after"), "compile rejection did not restore the original map ownership")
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
				require.Equal(t, failure, err)
				require.NotNil(t, entry)
				require.Equal(t, "Configuration rejected", entry.Action)
				require.Equal(t, tc.reason, entry.Details)
				require.Equal(t, "config", entry.Target)
				require.Equal(t, "error", entry.Result)
				require.Zero(t, calls, "want no topology calls")
				require.Nil(t, d.apply.rollbackPending)
				require.Same(t, prev, d.live.Load())
				require.Nil(t, entry.FirewallApply)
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
		require.Equal(t, failure, err)
		require.Nil(t, entry)
		require.Zero(t, calls, "want no topology calls")
		require.Nil(t, d.apply.rollbackPending)
	})
	t.Run("ordinary failure has no firewall metadata", func(t *testing.T) {
		d := newApplyFailureFixture(nil)
		failure := atConfigStage(errors.New("private listener detail"), "prepare listener")
		err, entry := run(d, failure, applyRollbackCheckpoint{})
		require.Equal(t, failure, err)
		require.NotNil(t, entry)
		require.Equal(t, "Configuration apply failed", entry.Action)
		require.Equal(t, "prepare listener", entry.Details)
		require.Nil(t, entry.FirewallApply)
		require.Nil(t, d.apply.rollbackPending)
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
				assert.Same(t, previous, cfg, "rollback read did not use the prior configuration before detaching")
				assert.Zero(t, commands, "rollback read did not use the prior configuration before detaching")
				return topology.Topology{}, errors.New("private rollback detail")
			}
			d.opt.Firewall = &netfilter.Firewall{IPTables: "fixture-firewall", Run: applyFailureFixtureRunner(func(_ context.Context, input, name string, args ...string) error {
				commands++
				if input != "" || name != "fixture-firewall" || len(args) < 4 || args[3] != "-D" {
					assert.Failf(t, "unexpected fake detach request", "%s %v", name, args)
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
			require.EqualError(t, err, wantError)
			require.ErrorIs(t, err, failure)
			require.NotNil(t, entry)
			require.Equal(t, "Configuration apply failed", entry.Action)
			require.Equal(t, "config", entry.Target)
			require.Equal(t, "error", entry.Result)
			require.Equal(t, wantDetails, entry.Details)
			require.NotNil(t, entry.FirewallApply)
			require.Equal(t, &journal.RestoreDiagnostic{ExitCode: 2, Line: 5, Table: "nat"}, entry.FirewallApply.Restore)
			require.Nil(t, entry.FirewallApply.RollbackRestore)
			require.NotContains(t, entry.Details, "private")
			wantPlan := netfilter.Plan{Mode: model.InterceptRedirect, Backend: model.FirewallBackendIPTables}
			require.Equal(t, 1, topologyReads)
			if livePlan {
				require.Positive(t, commands)
			} else {
				require.Zero(t, commands)
			}
			require.Equal(t, livePlan, d.planDetachPending)
			require.Equal(t, livePlan, d.planOn)
			require.False(t, d.planPending)
			require.Nil(t, d.dnsPolicy)
			require.Zero(t, d.dnsBoundIfIndex)
			require.Same(t, previous, d.cfg)
			require.Same(t, previous, d.live.Load())
			require.Same(t, previous, d.apply.rollbackPending)
			require.Equal(t, []string{"old-lan"}, d.apply.rollbackIngress)
			require.Equal(t, wantPlan, d.plan)
		})
	}
}
