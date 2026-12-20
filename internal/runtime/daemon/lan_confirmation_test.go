package daemon

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplyPersistsStrictIngressTransitions(t *testing.T) {
	for _, tc := range []struct {
		name       string
		before     model.LAN
		edit       func(*model.LAN)
		wantStrict bool
	}{
		{name: "unrelated legacy Apply"},
		{name: "portable strict backup with unchanged membership",
			edit: func(l *model.LAN) { l.StrictIngress = true }, wantStrict: true},
		{name: "primary reassignment", edit: func(l *model.LAN) { l.Interface = "br-new" }, wantStrict: true},
		{name: "add ingress", edit: func(l *model.LAN) { l.AdditionalInterfaces = []string{"br-extra"} }, wantStrict: true},
		{name: "multi to single", before: model.LAN{AdditionalInterfaces: []string{"br-extra"}},
			edit: func(l *model.LAN) { l.AdditionalInterfaces = nil }, wantStrict: true},
		{name: "add WAN exclusion", edit: func(l *model.LAN) { l.AdditionalWANs = []string{"eth3"} }, wantStrict: true},
		{name: "remove WAN exclusion", before: model.LAN{AdditionalWANs: []string{"eth3"}},
			edit: func(l *model.LAN) { l.AdditionalWANs = nil }, wantStrict: true},
		{name: "omitted prior strict", before: model.LAN{StrictIngress: true},
			edit: func(l *model.LAN) { l.StrictIngress = false }, wantStrict: true},
		{name: "revoke saved confirmation without strict marker",
			before: model.LAN{ConfirmedLANs: map[string]string{"br-lan": strings.Repeat("a", 64)}},
			edit:   func(l *model.LAN) { l.ConfirmedLANs = nil }, wantStrict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdMemoryLimit(t)
			ctx := t.Context()
			cfg := quietConfig(t)
			cfg.DNS.Listen = "0.0.0.0:0"
			cfg.LAN = tc.before
			cfg.LAN.Interface = "br-lan"
			path := writeSavedConfig(t, cfg)
			d := newMemoryDaemon(t, path, &watchdogRunner{})
			t.Cleanup(d.shutdown)
			d.mu.Lock()
			blocked, err := d.startLocked(ctx, d.applyLocked)
			d.mu.Unlock()
			require.NoError(t, err, "startup")
			require.Nil(t, blocked, "startup blocked")
			draft := d.Config()
			draft.DNS.FirefoxCanary = !draft.DNS.FirefoxCanary
			if tc.edit != nil {
				tc.edit(&draft.LAN)
			}
			d.readTopology = func(candidate *model.Config) (topology.Topology, error) {
				assert.Equal(t, tc.wantStrict, candidate.LAN.StrictIngress, "topology read strict_ingress")
				return topology.Topology{Ingress: topology.IngressSelection{Interfaces: candidate.LAN.IngressInterfaces()}}, nil
			}
			require.NoError(t, d.Apply(ctx, draft))
			saved, err := configstore.Load(path)
			require.NoError(t, err)
			require.Equal(t, tc.wantStrict, draft.LAN.StrictIngress, "noncanonical response strict_ingress")
			require.Equal(t, tc.wantStrict, d.Config().LAN.StrictIngress, "noncanonical runtime strict_ingress")
			require.Equal(t, tc.wantStrict, saved.LAN.StrictIngress, "noncanonical disk strict_ingress")
			require.Equal(t, d.Config().Revision, draft.Revision, "noncanonical revision")
		})
	}
}

func TestApplyNativeToLegacyDoesNotGrantImplicitLANConsent(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br-lan"
	cfg.Firewall.Backend = model.FirewallBackendNFTables
	port := freeTCPPort(t)
	cfg.DNS.Listen = "127.0.0.1:" + strconv.Itoa(int(port))
	path := writeSavedConfig(t, cfg)
	runner := &nativeLifecycleRunner{dnsPort: port}
	d := newMemoryDaemon(t, path, runner)
	d.opt.Firewall.IPTables = filepath.Join(t.TempDir(), "no-iptables")
	t.Cleanup(d.shutdown)
	d.readTopology = func(cfg *model.Config) (topology.Topology, error) {
		// Model a confirmable bridge: native and strict legacy both exclude
		// it; only legacy single-ingress compatibility opens interception.
		eligible := []string{}
		if cfg.Firewall.EffectiveBackend() == model.FirewallBackendIPTables && !cfg.LAN.StrictIngress {
			eligible = []string{"br-lan"}
		}
		return topology.Topology{Ingress: topology.IngressSelection{Interfaces: eligible}}, nil
	}
	d.mu.Lock()
	blocked, err := d.startLocked(ctx, d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "native startup")
	require.Nil(t, blocked, "native startup blocked")
	d.opt.Firewall.IPTables = availableIPTablesLegacy(t)

	draft := d.Config()
	draft.Firewall.Backend = model.FirewallBackendIPTables
	require.NoError(t, d.Apply(ctx, draft))
	persisted, err := configstore.Load(path)
	require.NoError(t, err)
	lan, ingress, known, _ := d.AppliedIngress()
	require.True(t, draft.LAN.StrictIngress, "migration granted implicit consent: response strict_ingress")
	require.True(t, persisted.LAN.StrictIngress, "migration granted implicit consent: disk strict_ingress")
	require.True(t, lan.StrictIngress, "migration granted implicit consent: runtime strict_ingress")
	require.True(t, known, "migration granted implicit consent: ingress known")
	require.Empty(t, ingress.Interfaces, "migration granted implicit consent: ingress=%+v", ingress)
	require.NotContains(t, runner.restoreInput, "-i br-lan ", "migration granted implicit consent")
}

func TestNormalizeStrictIngressUsesEffectiveBackend(t *testing.T) {
	before := &model.Config{LAN: model.LAN{Interface: "br-lan"}}
	draft := *before
	draft.Firewall.Backend = model.FirewallBackendIPTables
	normalizeStrictIngress(&draft, before)
	require.False(t, draft.LAN.StrictIngress, "spelling out the default backend latched strict ingress")
	draft.Firewall.Backend = model.FirewallBackendNFTables
	normalizeStrictIngress(&draft, before)
	require.True(t, draft.LAN.StrictIngress, "switching to a new effective backend did not latch strict ingress")
}

func TestApplyRemovingScopeDoesNotGrantImplicitLANConsent(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := scopeRecoveryConfig(t, freeTCPPort(t))
	cfg.Intercept.Mode = model.InterceptTProxy
	cfg.LAN.Interface, cfg.LAN.AdditionalInterfaces = cfg.OpenWrtScope.Ingress, nil
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &scopeRecoveryRunner{})
	t.Cleanup(d.shutdown)
	// A management-only startup is sufficient: the selected scope still
	// determines prior consent even when its DNS address is unavailable.
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		return kmods.TProxyReadiness{State: kmods.TProxyReady}
	}
	d.readTopology = func(cfg *model.Config) (topology.Topology, error) {
		snapshot := topology.Topology{Ingress: topology.IngressSelection{Interfaces: []string{}}}
		if cfg.OpenWrtScope != nil {
			snapshot.ScopeUnavailable = "scoped DNS address not assigned"
		} else if !cfg.LAN.StrictIngress {
			snapshot.Ingress.Interfaces = []string{cfg.LAN.Interface}
		}
		return snapshot, nil
	}
	d.mu.Lock()
	blocked, err := d.startLocked(ctx, d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "scoped startup")
	require.NotNil(t, blocked, "scoped startup blocked")
	draft := d.Config()
	draft.OpenWrtScope = nil
	draft.Intercept.Mode = model.InterceptRedirect
	require.NoError(t, d.Apply(ctx, draft))
	_, ingress, known, _ := d.AppliedIngress()
	require.True(t, draft.LAN.StrictIngress, "scope removal granted implicit consent: strict")
	require.True(t, known, "scope removal granted implicit consent: known")
	require.Empty(t, ingress.Interfaces, "scope removal granted implicit consent: ingress=%+v", ingress)
}

func TestLANConfirmationTopologyFailurePreservesAppliedConfig(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br-lan"
	path := writeSavedConfig(t, cfg)
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, path, runner)
	t.Cleanup(d.shutdown)
	require.NoError(t, d.Apply(ctx, cfg))
	applies := runner.applyCalls
	draft := d.Config()
	draft.LAN.ConfirmedLANs = map[string]string{"br-lan": strings.Repeat("a", 64)}
	unavailable := errors.New("topology unavailable")
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{}, unavailable
	}
	require.ErrorIs(t, d.Apply(ctx, draft), unavailable, "confirmation lost topology error")
	saved, err := configstore.Load(path)
	require.NoError(t, err)
	live := d.Config()
	require.Equal(t, applies, runner.applyCalls, "failed confirmation changed the firewall")
	require.Equal(t, cfg.Revision, live.Revision, "failed confirmation changed the active configuration")
	require.Empty(t, live.LAN.ConfirmedLANs, "failed confirmation changed active LAN policy")
	require.Empty(t, saved.LAN.ConfirmedLANs, "failed confirmation changed saved LAN policy")
}

func TestApplyLANConfirmationAdmissionAndRuntimeVeto(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br-lan"
	path := writeSavedConfig(t, cfg)
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, path, runner)
	t.Cleanup(d.shutdown)
	digest, obsolete := strings.Repeat("a", 64), strings.Repeat("b", 64)
	topologyReads := 0
	veto := false
	readTopology := func(cfg *model.Config) (topology.Topology, error) {
		topologyReads++
		top := topology.Topology{Ingress: topology.IngressSelection{Interfaces: []string{}}}
		if !veto {
			top.LANConfirmationCandidates = map[string]string{"br-lan": digest}
			if cfg.LAN.ConfirmedLANs["br-lan"] == digest || !cfg.LAN.StrictIngress && len(cfg.LAN.ConfirmedLANs) == 0 {
				top.Ingress.Interfaces = []string{"br-lan"}
			}
		} else {
			top.Ingress.Skipped = []topology.IngressSkip{{Interface: "br-lan", Reason: "configured WAN interface"}}
		}
		return top, nil
	}
	d.readTopology = readTopology
	require.NoError(t, d.Apply(ctx, cfg))
	draft := d.Config()
	draft.LAN.ConfirmedLANs = map[string]string{"br-lan": obsolete}
	d.planDetachPending = true // An invalid confirmation must not trigger pending cleanup.
	require.ErrorContains(t, d.Apply(ctx, draft), "confirmation", "new stale confirmation accepted")
	require.True(t, d.planDetachPending, "stale confirmation changed the current runtime before rejection")
	require.False(t, runner.missing, "stale confirmation changed the current runtime before rejection")
	require.Equal(t, 1, runner.applyCalls, "stale confirmation changed the current runtime before rejection")
	require.Equal(t, draft.Revision, d.Config().Revision, "stale confirmation changed the current runtime before rejection")
	d.planDetachPending = false
	draft.LAN.ConfirmedLANs["br-lan"] = digest
	require.ErrorIs(t, d.Apply(RestrictPanelAccess(ctx), draft), ErrPanelAccess, "token-exempt confirmation")
	reads := topologyReads
	require.NoError(t, d.Apply(ctx, draft))
	require.Equal(t, reads+1, topologyReads, "successful Apply did not reuse one snapshot")
	require.True(t, draft.LAN.StrictIngress, "successful Apply did not normalize strict_ingress")
	require.Equal(t, d.Config().Revision, draft.Revision, "successful Apply did not normalize revision")
	draft.LAN.StrictIngress = false
	draft.LAN.ConfirmedLANs["br-lan"] = obsolete
	lan, ingress, known, _ := d.AppliedIngress()
	require.True(t, known, "caller changed installed confirmation: known")
	require.True(t, lan.StrictIngress, "caller changed installed confirmation: %+v", lan)
	require.Equal(t, digest, lan.ConfirmedLANs["br-lan"], "caller changed installed confirmation: %+v", lan)
	require.Equal(t, []string{"br-lan"}, ingress.Interfaces, "caller changed installed confirmation: %+v", ingress)
	lan.ConfirmedLANs["br-lan"] = obsolete
	require.Equal(t, digest, d.Config().LAN.ConfirmedLANs["br-lan"], "caller mutated the confirmation through AppliedIngress")
	require.ErrorContains(t, d.Apply(ctx, draft), "confirmation", "mutated stale confirmation accepted")
	require.ErrorIs(t, d.Apply(RestrictPanelAccess(ctx), draft), ErrPanelAccess, "token-exempt replacement")

	veto = true
	d.watch(ctx)
	checkVeto := func(d *Daemon, runner *watchdogRunner) {
		t.Helper()
		lan, got, ok, _ := d.AppliedIngress()
		require.True(t, ok, "stored evidence overrode a fresh veto: %+v", got)
		require.Equal(t, digest, lan.ConfirmedLANs["br-lan"], "stored evidence overrode a fresh veto: %+v", got)
		require.Empty(t, got.Interfaces, "stored evidence overrode a fresh veto: %+v", got)
		require.NotEmpty(t, got.Reason("br-lan"), "stored evidence overrode a fresh veto: %+v", got)
		require.NotContains(t, runner.restoreInput, "-i br-lan ", "stored evidence overrode a fresh veto: %+v", got)
	}
	checkVeto(d, runner)
	draft = d.Config()
	draft.DNS.FirefoxCanary = !draft.DNS.FirefoxCanary
	runner.applyErr = errors.New("reject draft")
	runner.applyErrAt = runner.applyCalls + 1
	require.ErrorIs(t, d.Apply(RestrictPanelAccess(ctx), draft), runner.applyErr, "dormant evidence prevented unrelated Apply before firewall stage")
	checkVeto(d, runner)

	d.shutdown()
	lan, _, known, _ = d.AppliedIngress()
	require.False(t, known, "unknown installed state did not return the configured confirmation")
	require.Equal(t, digest, lan.ConfirmedLANs["br-lan"], "unknown installed state did not return the configured confirmation")
	lan.ConfirmedLANs["br-lan"] = obsolete
	lan, _, _, _ = d.AppliedIngress()
	require.Equal(t, digest, lan.ConfirmedLANs["br-lan"], "unknown installed state exposed the live confirmation map")
	restartRunner := &watchdogRunner{}
	restarted := newMemoryDaemon(t, path, restartRunner)
	restarted.readTopology = readTopology
	t.Cleanup(restarted.shutdown)
	restarted.mu.Lock()
	blocked, err := restarted.startLocked(ctx, restarted.applyLocked)
	restarted.mu.Unlock()
	require.NoError(t, err, "restart with dormant confirmation")
	require.Nil(t, blocked, "restart with dormant confirmation")
	checkVeto(restarted, restartRunner)
	draft = restarted.Config()
	draft.LAN.ConfirmedLANs = nil
	draft.LAN.StrictIngress = false
	require.NoError(t, restarted.Apply(RestrictPanelAccess(ctx), draft), "token-exempt revocation was not applied in strict mode")
	require.True(t, draft.LAN.StrictIngress, "token-exempt revocation was not applied in strict mode")
	require.Empty(t, restarted.Config().LAN.ConfirmedLANs, "token-exempt revocation was not applied in strict mode")
}
