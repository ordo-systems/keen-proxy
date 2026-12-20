package daemon

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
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
			if err != nil || blocked != nil {
				t.Fatalf("startup: blocked=%t error=%v", blocked != nil, err)
			}
			draft := d.Config()
			draft.DNS.FirefoxCanary = !draft.DNS.FirefoxCanary
			if tc.edit != nil {
				tc.edit(&draft.LAN)
			}
			d.readTopology = func(candidate *model.Config) (topology.Topology, error) {
				if candidate.LAN.StrictIngress != tc.wantStrict {
					t.Errorf("topology read got strict_ingress=%t, want %t", candidate.LAN.StrictIngress, tc.wantStrict)
				}
				return topology.Topology{Ingress: topology.IngressSelection{Interfaces: candidate.LAN.IngressInterfaces()}}, nil
			}
			if err := d.Apply(ctx, draft); err != nil {
				t.Fatal(err)
			}
			saved, err := configstore.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			if draft.LAN.StrictIngress != tc.wantStrict || d.Config().LAN.StrictIngress != tc.wantStrict ||
				saved.LAN.StrictIngress != tc.wantStrict || draft.Revision != d.Config().Revision {
				t.Fatalf("noncanonical response/runtime/disk: strict_ingress=%t/%t/%t, want %t",
					draft.LAN.StrictIngress, d.Config().LAN.StrictIngress, saved.LAN.StrictIngress, tc.wantStrict)
			}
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
	if err != nil || blocked != nil {
		t.Fatalf("native startup: blocked=%t error=%v", blocked != nil, err)
	}
	d.opt.Firewall.IPTables = availableIPTablesLegacy(t)

	draft := d.Config()
	draft.Firewall.Backend = model.FirewallBackendIPTables
	if err := d.Apply(ctx, draft); err != nil {
		t.Fatal(err)
	}
	persisted, err := configstore.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	lan, ingress, known, _ := d.AppliedIngress()
	if !draft.LAN.StrictIngress || !persisted.LAN.StrictIngress || !lan.StrictIngress || !known ||
		len(ingress.Interfaces) != 0 || strings.Contains(runner.restoreInput, "-i br-lan ") {
		t.Fatalf("migration granted implicit consent: strict response/disk/runtime=%t/%t/%t, ingress=%+v known=%t",
			draft.LAN.StrictIngress, persisted.LAN.StrictIngress, lan.StrictIngress, ingress, known)
	}
}

func TestNormalizeStrictIngressUsesEffectiveBackend(t *testing.T) {
	before := &model.Config{LAN: model.LAN{Interface: "br-lan"}}
	draft := *before
	draft.Firewall.Backend = model.FirewallBackendIPTables
	normalizeStrictIngress(&draft, before)
	if draft.LAN.StrictIngress {
		t.Fatal("spelling out the default backend latched strict ingress")
	}
	draft.Firewall.Backend = model.FirewallBackendNFTables
	normalizeStrictIngress(&draft, before)
	if !draft.LAN.StrictIngress {
		t.Fatal("switching to a new effective backend did not latch strict ingress")
	}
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
	if err != nil || blocked == nil {
		t.Fatalf("scoped startup: blocked=%t error=%v", blocked != nil, err)
	}
	draft := d.Config()
	draft.OpenWrtScope = nil
	draft.Intercept.Mode = model.InterceptRedirect
	if err := d.Apply(ctx, draft); err != nil {
		t.Fatal(err)
	}
	_, ingress, known, _ := d.AppliedIngress()
	if !draft.LAN.StrictIngress || !known || len(ingress.Interfaces) != 0 {
		t.Fatalf("scope removal granted implicit consent: strict=%t ingress=%+v known=%t", draft.LAN.StrictIngress, ingress, known)
	}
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
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	applies := runner.applyCalls
	draft := d.Config()
	draft.LAN.ConfirmedLANs = map[string]string{"br-lan": strings.Repeat("a", 64)}
	unavailable := errors.New("topology unavailable")
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{}, unavailable
	}
	if err := d.Apply(ctx, draft); !errors.Is(err, unavailable) {
		t.Fatalf("confirmation lost topology error: %v", err)
	}
	saved, err := configstore.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	live := d.Config()
	if runner.applyCalls != applies || live.Revision != cfg.Revision || len(live.LAN.ConfirmedLANs) != 0 || len(saved.LAN.ConfirmedLANs) != 0 {
		t.Fatal("failed confirmation changed the firewall, active configuration or saved LAN policy")
	}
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
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	draft := d.Config()
	draft.LAN.ConfirmedLANs = map[string]string{"br-lan": obsolete}
	d.planDetachPending = true // An invalid confirmation must not trigger pending cleanup.
	if err := d.Apply(ctx, draft); err == nil || !strings.Contains(err.Error(), "confirmation") {
		t.Fatalf("new stale confirmation accepted: %v", err)
	}
	if !d.planDetachPending || runner.missing || runner.applyCalls != 1 || d.Config().Revision != draft.Revision {
		t.Fatal("stale confirmation changed the current runtime before rejection")
	}
	d.planDetachPending = false
	draft.LAN.ConfirmedLANs["br-lan"] = digest
	if err := d.Apply(RestrictPanelAccess(ctx), draft); !errors.Is(err, ErrPanelAccess) {
		t.Fatalf("token-exempt confirmation returned %v", err)
	}
	reads := topologyReads
	if err := d.Apply(ctx, draft); err != nil {
		t.Fatal(err)
	}
	if topologyReads != reads+1 || !draft.LAN.StrictIngress || draft.Revision != d.Config().Revision {
		t.Fatal("successful Apply did not reuse one snapshot or normalize the response")
	}
	draft.LAN.StrictIngress = false
	draft.LAN.ConfirmedLANs["br-lan"] = obsolete
	lan, ingress, known, _ := d.AppliedIngress()
	if !known || !lan.StrictIngress || lan.ConfirmedLANs["br-lan"] != digest || !slices.Equal(ingress.Interfaces, []string{"br-lan"}) {
		t.Fatalf("caller changed installed confirmation: %+v; %+v known=%t", lan, ingress, known)
	}
	lan.ConfirmedLANs["br-lan"] = obsolete
	if applied := d.Config(); applied.LAN.ConfirmedLANs["br-lan"] != digest {
		t.Fatal("caller mutated the confirmation through AppliedIngress")
	}
	if err := d.Apply(ctx, draft); err == nil || !strings.Contains(err.Error(), "confirmation") {
		t.Fatalf("mutated stale confirmation accepted: %v", err)
	}
	if err := d.Apply(RestrictPanelAccess(ctx), draft); !errors.Is(err, ErrPanelAccess) {
		t.Fatalf("token-exempt replacement returned %v", err)
	}

	veto = true
	d.watch(ctx)
	checkVeto := func(d *Daemon, runner *watchdogRunner) {
		t.Helper()
		lan, got, ok, _ := d.AppliedIngress()
		if !ok || lan.ConfirmedLANs["br-lan"] != digest || len(got.Interfaces) != 0 ||
			got.Reason("br-lan") == "" || strings.Contains(runner.restoreInput, "-i br-lan ") {
			t.Fatalf("stored evidence overrode a fresh veto: %+v (known=%t)", got, ok)
		}
	}
	checkVeto(d, runner)
	draft = d.Config()
	draft.DNS.FirefoxCanary = !draft.DNS.FirefoxCanary
	runner.applyErr = errors.New("reject draft")
	runner.applyErrAt = runner.applyCalls + 1
	if err := d.Apply(RestrictPanelAccess(ctx), draft); !errors.Is(err, runner.applyErr) {
		t.Fatalf("dormant evidence prevented unrelated Apply before firewall stage: %v", err)
	}
	checkVeto(d, runner)

	d.shutdown()
	lan, _, known, _ = d.AppliedIngress()
	if known || lan.ConfirmedLANs["br-lan"] != digest {
		t.Fatal("unknown installed state did not return the configured confirmation")
	}
	lan.ConfirmedLANs["br-lan"] = obsolete
	lan, _, _, _ = d.AppliedIngress()
	if lan.ConfirmedLANs["br-lan"] != digest {
		t.Fatal("unknown installed state exposed the live confirmation map")
	}
	restartRunner := &watchdogRunner{}
	restarted := newMemoryDaemon(t, path, restartRunner)
	restarted.readTopology = readTopology
	t.Cleanup(restarted.shutdown)
	restarted.mu.Lock()
	blocked, err := restarted.startLocked(ctx, restarted.applyLocked)
	restarted.mu.Unlock()
	if err != nil || blocked != nil {
		t.Fatalf("restart with dormant confirmation: blocked=%t error=%v", blocked != nil, err)
	}
	checkVeto(restarted, restartRunner)
	draft = restarted.Config()
	draft.LAN.ConfirmedLANs = nil
	draft.LAN.StrictIngress = false
	if err := restarted.Apply(RestrictPanelAccess(ctx), draft); err != nil || !draft.LAN.StrictIngress ||
		len(restarted.Config().LAN.ConfirmedLANs) != 0 {
		t.Fatalf("token-exempt revocation was not applied in strict mode: %v", err)
	}
}
