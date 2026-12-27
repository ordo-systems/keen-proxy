package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/catalog"
	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplyBlockedRouterTransportValidationErrors(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Connections: []model.Connection{
		{
			ID: "carrier", Type: model.ConnSingBox, Disabled: true,
			Outbound: map[string]any{"type": "direct", "bind_interface": "kp-carrier"},
		},
		{
			ID: "child", Type: model.ConnLink, Detour: "carrier",
			Link: "vless://11111111-2222-3333-4444-555555555555@198.51.100.2:8443?type=tcp",
		},
		{
			// This profile is not behind the disabled carrier and lacks the TLS required by the core.
			ID: "invalid", Type: model.ConnSingBox,
			Outbound: map[string]any{"type": "anytls", "server": "198.51.100.2", "server_port": 443, "password": "test-password"},
		},
	}}
	const want = "core rejected connection parameters: check type, required fields, and keys"
	require.EqualError(t, d.Apply(t.Context(), cfg), want)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, d.Apply(ctx, cfg), context.Canceled)
}

// Apply marks only failures from sing-box object construction, which can quote
// local files named by raw profiles. Validation and compile reasons stay
// unmarked so the API can show them to callers without the panel token.
func TestApplyMarksOnlyEngineConstructionErrors(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	require.NoError(t, d.Apply(t.Context(), quietConfig(t)))
	certificate := filepath.Join(t.TempDir(), "certificate")
	require.NoError(t, os.WriteFile(certificate, []byte("not a certificate"), 0o600))
	for _, tc := range []struct {
		name       string
		connection []model.Connection
		want       string
		engine     bool
	}{
		{"fallback cycle", []model.Connection{
			{ID: "fi", Type: model.ConnLink, Link: "socks5://203.0.113.1:1080", Fallback: "nl"},
			{ID: "nl", Type: model.ConnLink, Link: "socks5://203.0.113.2:1080", Fallback: "fi"},
		}, "fallback cycle", false},
		{"engine construction", []model.Connection{{ID: "raw", Type: model.ConnSingBox, Outbound: map[string]any{
			"type": "trojan", "server": "192.0.2.1", "server_port": 443, "password": "p",
			"tls": map[string]any{"enabled": true, "server_name": "example.com", "certificate_path": certificate},
		}}}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			draft := d.Config()
			draft.Revision = ""
			draft.Connections = tc.connection
			err := d.Apply(t.Context(), draft)
			require.Error(t, err, "want %q, engine construction %t", tc.want, tc.engine)
			if tc.want != "" {
				require.ErrorContains(t, err, tc.want)
			}
			if tc.engine {
				require.ErrorIs(t, err, ErrEngineApply)
			} else {
				require.NotErrorIs(t, err, ErrEngineApply)
			}
		})
	}
}

func TestApplyStopsBeforeTopologyWhenDaemonStopsDuringPreflight(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	require.NoError(t, d.Apply(ctx, cfg))

	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	d.runCtx = runCtx
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		stop()
		return kmods.TProxyReadiness{State: kmods.TProxyReady}
	}
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		assert.Fail(t, "Apply read topology after the daemon stopped")
		return topology.Topology{}, errors.New("synthetic topology failure")
	}

	next := d.Config()
	next.Intercept.Mode = model.InterceptTProxy
	require.ErrorIs(t, d.Apply(ctx, next), errDaemonStopping)
	got := d.Config()
	require.Equal(t, cfg.Revision, got.Revision, "stopping Apply replaced active interception: revision=%q mode=%s installs=%d", got.Revision, got.Intercept.Mode, runner.applyCalls)
	require.Equal(t, model.InterceptRedirect, got.Intercept.Mode, "stopping Apply replaced active interception: revision=%q mode=%s installs=%d", got.Revision, got.Intercept.Mode, runner.applyCalls)
	require.Equal(t, 1, runner.applyCalls, "stopping Apply replaced active interception: revision=%q mode=%s installs=%d", got.Revision, got.Intercept.Mode, runner.applyCalls)
}

func TestLiveApplyPublishesAfterSaveAndSupersedesDeferredWrite(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.API.NoTokenFrom = []string{"192.0.2.0/24"}
	path := writeSavedConfig(t, cfg)
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	require.NoError(t, d.Apply(ctx, cfg))

	diskFull := errors.New("synthetic disk full")
	var duringSave []netip.Prefix
	d.saveConfig = func(string, *model.Config) error {
		// NoTokenFrom is a lock-free policy read while Apply holds the lock.
		duringSave = d.NoTokenFrom()
		return diskFull
	}
	unsaved := d.Config()
	unsaved.API.NoTokenFrom = []string{"198.51.100.0/24"}
	err := d.Apply(ctx, unsaved)
	require.ErrorIs(t, err, ErrConfigNotSaved, "want a committed configuration with a save error")
	require.ErrorIs(t, err, diskFull, "want a committed configuration with a save error")
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, duringSave, "policy during failing save")
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, d.NoTokenFrom(), "policy after failing save")
	require.NotEqual(t, cfg.Revision, unsaved.Revision, "unsaved Apply did not publish its new revision and mark the save pending")
	require.Equal(t, d.Config().Revision, unsaved.Revision, "unsaved Apply did not publish its new revision and mark the save pending")
	require.True(t, d.Status(ctx).SavePending, "unsaved Apply did not publish its new revision and mark the save pending")
	saved, err := configstore.Load(path)
	require.NoError(t, err)
	require.Equal(t, []string{"192.0.2.0/24"}, saved.API.NoTokenFrom, "policy on disk after failing save")

	d.saveConfig = func(path string, cfg *model.Config) error {
		duringSave = d.NoTokenFrom()
		return configstore.Save(path, cfg)
	}
	next := d.Config()
	next.API.NoTokenFrom = []string{"203.0.113.0/24"}
	require.NoError(t, d.Apply(ctx, next))
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, duringSave, "policy during successful save")
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, d.NoTokenFrom(), "policy after successful save")
	require.NotEqual(t, unsaved.Revision, next.Revision, "saved Apply did not publish its new revision and clear the superseded pending save")
	require.Equal(t, d.Config().Revision, next.Revision, "saved Apply did not publish its new revision and clear the superseded pending save")
	require.False(t, d.Status(ctx).SavePending, "saved Apply did not publish its new revision and clear the superseded pending save")
	saved, err = configstore.Load(path)
	require.NoError(t, err)
	require.Equal(t, []string{"203.0.113.0/24"}, saved.API.NoTokenFrom, "policy on disk after successful save")
}

var errApplyEntryTopology = errors.New("fixture topology unavailable")

// Keep even unexpected fallthrough before listener construction: the rule-set
// directory is a regular file, and every platform dependency is synthetic.
func applyEntryFixture(t *testing.T) (*Daemon, *model.Config) {
	t.Helper()
	holdMemoryLimit(t)
	cfg := &model.Config{LAN: model.LAN{Interface: "br-fixture"}}
	cfg.Defaults()
	for i := range cfg.GeoIP.Databases {
		cfg.GeoIP.Databases[i].Enabled = false
	}
	cfg.Revision = "fixture:1"
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), applyEntryRunner{t})
	d.cfg = cfg
	d.live.Store(cfg)
	d.opt.RuleSetDir = filepath.Join(d.opt.RuleSetDir, "blocked-rule-sets")
	require.NoError(t, os.WriteFile(d.opt.RuleSetDir, nil, 0o600))
	d.readDirectSources = func() ([]DirectSourceAddress, error) {
		assert.Fail(t, "unexpected inventory read")
		return nil, nil
	}
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{}, errApplyEntryTopology
	}
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		return kmods.TProxyReadiness{State: kmods.TProxyReady}
	}
	d.saveConfig = func(string, *model.Config) error {
		assert.Fail(t, "pre-listener failure attempted to save a draft")
		return errors.New("unexpected save")
	}
	return d, d.Config()
}

type applyEntryRunner struct{ t *testing.T }

func (r applyEntryRunner) Run(_ context.Context, input, name string, args ...string) error {
	if input == "" && name == "nft" && slices.Equal(args, []string{"list", "table", "inet", "fw4"}) {
		return nil
	}
	assert.Failf(r.t, "unexpected firewall operation", "%s %v", name, args)
	return errors.New("unexpected firewall operation")
}

func applyEntryContext(t *testing.T) context.Context {
	t.Helper()
	return WithActor(t.Context(), Actor{Who: "fixture-user", From: "192.0.2.9"})
}

func expectApplyEntryRejection(t *testing.T, d *Daemon, reason string) {
	t.Helper()
	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	if reason == "" {
		assert.Empty(t, entries, "unexpected audit")
		return
	}
	if assert.Len(t, entries, 1, "audit must report only %q with request attribution, got %+v", reason, entries) {
		assert.Equal(t, "fixture-user", entries[0].Actor, "audit must report only %q with request attribution, got %+v", reason, entries)
		assert.Equal(t, "Configuration rejected", entries[0].Action, "audit must report only %q with request attribution, got %+v", reason, entries)
		assert.Equal(t, "config", entries[0].Target, "audit must report only %q with request attribution, got %+v", reason, entries)
		assert.Equal(t, "error", entries[0].Result, "audit must report only %q with request attribution, got %+v", reason, entries)
		assert.Equal(t, reason+" (from 192.0.2.9)", entries[0].Details, "audit must report only %q with request attribution, got %+v", reason, entries)
	}
}

func TestApplyEntryErrorPriority(t *testing.T) {
	const presetID = "google"
	for _, step := range []string{"starting", "no snapshot", "stale", "restricted", "malformed", "source", "canceled", "stopping"} {
		t.Run(step, func(t *testing.T) {
			d, draft := applyEntryFixture(t)
			ctx, cancel := context.WithCancel(RestrictPanelAccess(applyEntryContext(t)))
			defer cancel()
			var want error
			var detail, reason string
			wantRevision := "fixture:1"
			inventoryReads, topologyReads := 0, 0
			d.readTopology = func(*model.Config) (topology.Topology, error) {
				topologyReads++
				return topology.Topology{}, errApplyEntryTopology
			}
			d.readDirectSources = func() ([]DirectSourceAddress, error) {
				inventoryReads++
				if d.mu.TryLock() {
					d.mu.Unlock()
					assert.Fail(t, "live source preflight escaped the configuration transaction")
				}
				return nil, nil
			}
			switch step {
			case "starting":
				d.opt.InitialConfig = d.cfg
				draft.LAN.Interface, draft.Intercept.Mode = "", ""
				draft.Groups = []model.Group{{Name: "Catalog", Target: model.TargetDirect,
					Preset: &model.Preset{ID: presetID, Version: "obsolete", AutoUpdate: true}}}
				draft.Revision, draft.API.Listen = "stale", "not-an-address"
				want = ErrConfigStarting
			case "no snapshot":
				d.cfg = nil
				d.live.Store(nil)
				wantRevision = ""
				want, reason = ErrStaleConfig, "stale configuration revision"
			case "stale":
				draft.Revision, draft.API.Listen = "stale", "not-an-address"
				want, reason = ErrStaleConfig, "stale configuration revision"
			case "restricted":
				draft.API.Listen = "not-an-address"
				want, reason = ErrPanelAccess, ErrPanelAccess.Error()
			case "malformed":
				draft.Intercept.Mode = "fixture-invalid-mode"
				detail, reason = "fixture-invalid-mode", "validate configuration"
			case "source":
				want = ErrDirectSourceUnavailable
				reason = "networks[0].direct_source_ipv4: Direct source address is not assigned to the router: 192.0.2.21"
			case "canceled":
				want = context.Canceled
			case "stopping":
				d.closed = true
				want = errDaemonStopping
			}
			if step == "malformed" || step == "source" {
				draft.Networks = []model.Network{{Name: "LAN", CIDR: "192.0.2.0/24", Mode: model.ModeSplit, DirectSourceIPv4: "192.0.2.21"}}
			}
			cancel() // Admission cancellation must not erase a more specific preflight rejection.
			err := d.Apply(ctx, draft)
			if want != nil {
				assert.ErrorIs(t, err, want)
			}
			if detail != "" {
				assert.ErrorContains(t, err, detail)
			}
			if step == "starting" {
				assert.Equal(t, "br0", draft.LAN.Interface, "early rejection skipped draft defaults")
				assert.Equal(t, model.InterceptRedirect, draft.Intercept.Mode, "early rejection skipped draft defaults")
				preset, ok := catalog.Find(presetID)
				require.True(t, ok, "bundled preset %q is missing", presetID)
				latest, _ := catalog.Update(model.Group{}, preset)
				group := draft.Groups[0]
				var revision string
				if group.Preset != nil {
					revision = group.Preset.Version
				}
				assert.Equal(t, latest.Preset.Version, revision, "early rejection skipped catalog refresh")
				assert.NotEmpty(t, group.Entries, "early rejection skipped catalog refresh")
			}
			wantReads := 0
			if step == "source" {
				wantReads = 1
			}
			assert.Equal(t, wantReads, inventoryReads, "rejection reached the wrong preflight")
			assert.Zero(t, topologyReads, "rejection reached the wrong preflight")
			expectApplyEntryRejection(t, d, reason)
			live := d.Config()
			if wantRevision == "" {
				assert.Nil(t, live, "rejection changed the accepted configuration")
			} else if assert.NotNil(t, live, "rejection changed the accepted configuration") {
				assert.Equal(t, wantRevision, live.Revision, "rejection changed the accepted configuration")
			}
		})
	}
}

func TestApplyEntryTransportValidation(t *testing.T) {
	for _, step := range []string{"DNS carrier", "compile", "blocked schema", "canceled blocked schema"} {
		t.Run(step, func(t *testing.T) {
			d, draft := applyEntryFixture(t)
			ctx := applyEntryContext(t)
			draft.Revision = ""
			var want error
			var reason, detail string
			switch step {
			case "DNS carrier":
				if runtime.GOOS == "linux" || runtime.GOOS == "android" {
					t.Skip("Linux verification would inspect host VPN topology")
				}
				draft.DNS.Route, draft.DNS.Connection = "connection", "carrier"
				draft.DNS.Upstreams = []string{"https://192.0.2.53/dns-query"}
				draft.Connections = []model.Connection{{
					ID: "carrier", Type: model.ConnSingBox,
					Outbound: map[string]any{"type": "direct", "bind_interface": "vpn-fixture"},
				}}
				reason = `dns.connection: interface "vpn-fixture" is not a verified outbound VPN`
				detail = reason
			case "compile":
				draft.Intercept.Mode = model.InterceptTProxy
				draft.Groups = []model.Group{{Name: "Synthetic", Target: model.TargetDirect, FakeIP: true, Entries: []string{"fixture.example"}}}
				draft.Connections = []model.Connection{{ID: "overlap", Type: model.ConnLink,
					Link: "trojan://fixture-password@198.18.0.2:443#overlap"}}
				want, reason = compile.ErrFakeIPPoolConflict, "compile configuration"
			default:
				draft.Connections = []model.Connection{
					{ID: "carrier", Type: model.ConnSingBox, Disabled: true,
						Outbound: map[string]any{"type": "direct", "bind_interface": "vpn-fixture"}},
					{ID: "child", Type: model.ConnLink, Detour: "carrier",
						Link: "vless://11111111-2222-3333-4444-555555555555@198.51.100.2:8443?type=tcp"},
					// The schema decoder rejects this before constructing the
					// local resolver, which can read real system DNS configuration.
					{ID: "invalid", Type: model.ConnSingBox,
						Outbound: map[string]any{"type": "fixture-invalid-schema"}},
				}
				if step == "canceled blocked schema" {
					ctxCanceled, cancel := context.WithCancel(ctx)
					cancel()
					ctx, want = ctxCanceled, context.Canceled
				} else {
					reason = "core rejected connection parameters: check type, required fields, and keys"
					detail = reason
				}
			}
			err := d.Apply(ctx, draft)
			if want != nil {
				assert.ErrorIs(t, err, want)
			}
			if detail != "" {
				assert.EqualError(t, err, detail)
			}
			expectApplyEntryRejection(t, d, reason)
		})
	}
}

func TestApplyEntryGeoSiteSourceIdentity(t *testing.T) {
	for _, step := range []string{"retarget", "convert", "retain", "new ID", "prior ordinary SRS"} {
		t.Run(step, func(t *testing.T) {
			d, draft := applyEntryFixture(t)
			const url = "https://catalog.example/geosite"
			source := model.NativeRuleSet{ID: "site", Name: "Catalog", URL: url, Digest: strings.Repeat("a", 64), GeoSiteTags: "github"}
			d.cfg.GeoSiteURL, d.cfg.NativeRuleSets = url, []model.NativeRuleSet{source}
			draft.GeoSiteURL = url
			reason := "converting or retargeting GeoSite selections requires recreating them with new IDs"
			var want error
			switch step {
			case "retarget":
				draft.GeoSiteURL = "https://mirror.example/geosite"
				source.URL = draft.GeoSiteURL
			case "convert":
				source.GeoSiteTags = ""
			default:
				want = ErrNativeSRSMissing
				switch step {
				case "retain":
					source.GeoSiteTags = "steam"
				case "new ID":
					source.ID = "fresh"
				case "prior ordinary SRS":
					d.cfg.NativeRuleSets[0].GeoSiteTags = ""
					d.cfg.NativeRuleSets[0].URL = "https://catalog.example/original.srs"
				}
				reason = `native SRS "` + source.ID + `": ` + ErrNativeSRSMissing.Error()
			}
			draft.NativeRuleSets = []model.NativeRuleSet{source}
			err := d.Apply(applyEntryContext(t), draft)
			if want != nil {
				assert.ErrorIs(t, err, want)
			} else {
				assert.EqualError(t, err, reason)
			}
			expectApplyEntryRejection(t, d, reason)
		})
	}
}

func TestApplyEntryRetiresReplacedFeedBeforeValidation(t *testing.T) {
	d, draft := applyEntryFixture(t)
	d.cfg.Subscriptions = []model.Subscription{{ID: "feed", Name: "Fixture", URL: "https://old.example/sub"}}
	draft.Subscriptions = []model.Subscription{{ID: "feed", Name: "Fixture", URL: "https://new.example/sub"}}
	draft.Connections = []model.Connection{{ID: "invalid-old-member", Type: model.ConnLink, Link: "bad://invalid", Subscription: "feed"}}
	require.ErrorIs(t, d.Apply(t.Context(), draft), errApplyEntryTopology, "replacing a feed should discard its invalid old member before validation")
	require.Empty(t, draft.Connections, "subscription preparation retained the old member or committed the rejected draft")
	require.Equal(t, "https://old.example/sub", d.Config().Subscriptions[0].URL, "subscription preparation retained the old member or committed the rejected draft")
}

func TestApplyEntryCandidateOwnershipOnFailedTopology(t *testing.T) {
	d, draft := applyEntryFixture(t)
	draft.LAN.AdditionalInterfaces = []string{"br-work"}
	draft.LAN.AdditionalWANs = []string{"wan-fixture"}
	const digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	draft.LAN.ConfirmedLANs = map[string]string{"br-work": digest}
	draft.Intercept.Mode = model.InterceptTProxy
	draft.OpenWrtScope = &model.OpenWrtScope{
		Ingress: "br-work", Group: "Work", DNSListen: "192.0.2.5:15354",
		DNSUpstream: "udp://10.77.0.53", TCPPort: 18080, ReplyMark: 12,
	}
	draft.Groups = []model.Group{{Name: "Work", Target: "carrier", Entries: []string{"work.example", "10.77.0.0/24"}}}
	draft.Connections = []model.Connection{{
		ID: "carrier", Type: model.ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "work-tunnel"},
	}}
	var staged *model.Config
	d.readTopology = func(candidate *model.Config) (topology.Topology, error) {
		staged = candidate
		if d.mu.TryLock() {
			d.mu.Unlock()
			assert.Fail(t, "topology validation escaped the configuration transaction")
		}
		return topology.Topology{}, errApplyEntryTopology
	}
	require.ErrorIs(t, d.Apply(t.Context(), draft), errApplyEntryTopology)
	require.False(t, draft.LAN.StrictIngress, "rejected draft received the staged ingress decision or lost its base revision")
	require.Equal(t, "fixture:1", draft.Revision, "rejected draft received the staged ingress decision or lost its base revision")
	require.NotNil(t, staged, "rejected draft received the staged ingress decision or lost its base revision")
	require.True(t, staged.LAN.StrictIngress, "rejected draft received the staged ingress decision or lost its base revision")
	draft.LAN.AdditionalInterfaces[0] = "changed"
	draft.LAN.AdditionalWANs[0] = "changed"
	delete(draft.LAN.ConfirmedLANs, "br-work")
	draft.OpenWrtScope.DNSListen = "192.0.2.6:15354"
	assert.Equal(t, []string{"br-work"}, []string(staged.LAN.AdditionalInterfaces), "topology saw an Apply candidate aliased to the caller's LAN or scope data")
	assert.Equal(t, []string{"wan-fixture"}, []string(staged.LAN.AdditionalWANs), "topology saw an Apply candidate aliased to the caller's LAN or scope data")
	assert.Equal(t, digest, staged.LAN.ConfirmedLANs["br-work"], "topology saw an Apply candidate aliased to the caller's LAN or scope data")
	if assert.NotNil(t, staged.OpenWrtScope, "topology saw an Apply candidate aliased to the caller's LAN or scope data") {
		assert.Equal(t, "192.0.2.5:15354", staged.OpenWrtScope.DNSListen, "topology saw an Apply candidate aliased to the caller's LAN or scope data")
	}
}

func TestApplyEntryFailedPublicationKeepsPriorDiskAndSnapshot(t *testing.T) {
	d, draft := applyEntryFixture(t)
	const priorLAN = "br-fixture"
	draft.LAN.Interface = "br-replacement"
	d.cfg.API.NoTokenFrom, draft.API.NoTokenFrom = []string{"192.0.2.0/24"}, []string{"198.51.100.0/24"}
	// Match the old root to the seeded active policy before attempting Apply.
	d.opt.ConfigPath = writeSavedConfig(t, d.cfg)
	saved, err := os.ReadFile(d.opt.ConfigPath)
	require.NoError(t, err)
	var visited []string
	d.readTopology = func(cfg *model.Config) (topology.Topology, error) {
		visited = append(visited, cfg.LAN.Interface)
		if cfg.LAN.Interface == priorLAN {
			return topology.Topology{}, errApplyEntryTopology
		}
		return topology.Topology{}, nil
	}
	var rollback *ApplyRollbackError
	var publish *os.PathError
	err = d.Apply(applyEntryContext(t), draft)
	assert.ErrorAs(t, err, &rollback, "Apply must classify failed rollback while retaining the publication cause without revealing its path")
	if assert.ErrorAs(t, err, &publish, "Apply must classify failed rollback while retaining the publication cause without revealing its path") {
		assert.Equal(t, d.opt.RuleSetDir, publish.Path, "Apply must classify failed rollback while retaining the publication cause without revealing its path")
	}
	assert.NotErrorIs(t, err, errApplyEntryTopology, "Apply must classify failed rollback while retaining the publication cause without revealing its path")
	assert.NotErrorIs(t, err, ErrConfigNotSaved, "Apply must classify failed rollback while retaining the publication cause without revealing its path")
	if err != nil {
		assert.NotContains(t, err.Error(), d.opt.RuleSetDir, "Apply must classify failed rollback while retaining the publication cause without revealing its path")
	}
	assert.Equal(t, []string{"br-replacement", priorLAN}, visited, "want draft then previous config")
	live := d.Config()
	if assert.NotNil(t, live, "failed Apply committed staged policy") {
		assert.Equal(t, priorLAN, live.LAN.Interface, "failed Apply committed staged policy")
		assert.Equal(t, "fixture:1", live.Revision, "failed Apply committed staged policy")
	}
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, d.NoTokenFrom(), "failed Apply committed staged policy")
	assert.False(t, draft.LAN.StrictIngress, "failed Apply committed staged policy")
	assert.Equal(t, "fixture:1", draft.Revision, "failed Apply committed staged policy")
	raw, err := os.ReadFile(d.opt.ConfigPath)
	if assert.NoError(t, err, "failed Apply changed saved configuration") {
		assert.Equal(t, saved, raw, "failed Apply changed saved configuration")
	}
}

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
	run := func(d *Daemon, err error, rollback applyRollbackCheckpoint) (*journal.Entry, error) {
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
				entry, err := run(d, failure, applyRollbackCheckpoint{previous: prev})
				require.Same(t, failure, err)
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
		entry, err := run(d, failure, applyRollbackCheckpoint{previous: prev})
		require.Same(t, failure, err)
		require.Nil(t, entry)
		require.Zero(t, calls, "want no topology calls")
		require.Nil(t, d.apply.rollbackPending)
	})
	t.Run("ordinary failure has no firewall metadata", func(t *testing.T) {
		d := newApplyFailureFixture(nil)
		failure := atConfigStage(errors.New("private listener detail"), "prepare listener")
		entry, err := run(d, failure, applyRollbackCheckpoint{})
		require.Same(t, failure, err)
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
			entry, err := run(d, failure, applyRollbackCheckpoint{previous: previous, ingress: []string{"old-lan"}})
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

func TestApplyNeighborRefreshRegression(t *testing.T) {
	const mac = "02:00:00:00:00:22"
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.21 0x1 0x2 02:00:00:00:00:22 * fixture-lan
192.0.2.22 0x1 0x2 02:00:00:00:00:22 * fixture-lan
192.0.2.23 0x1 0x2 02:00:00:00:00:33 * fixture-other
`
	oldIP := netip.MustParseAddr("192.0.2.20")
	old := devices.ARPBinding{IP: oldIP, Interface: "fixture-lan"}
	first := devices.ARPBinding{IP: netip.MustParseAddr("192.0.2.21"), Interface: "fixture-lan"}
	last := devices.ARPBinding{IP: netip.MustParseAddr("192.0.2.22"), Interface: "fixture-lan"}
	stale := devices.Neighbors{Unique: map[string]devices.ARPBinding{mac: old}}
	single := devices.Neighbors{
		Unique:  map[string]devices.ARPBinding{mac: last},
		Aliases: map[string][]devices.ARPBinding{mac: {first}},
	}
	multiple := devices.Neighbors{
		Unique:   map[string]devices.ARPBinding{},
		Multiple: map[string][]devices.ARPBinding{mac: {first, last}},
	}
	empty := devices.Neighbors{Unique: map[string]devices.ARPBinding{}}

	for _, tc := range []struct {
		name                             string
		save, off, pinned, missing       bool
		blocked, firstConfig, changedLAN bool
		changedPlan, pending, fenced     bool
		alreadyOff, multi, wantReject    bool
		want                             devices.Neighbors
	}{
		{name: "new_saved_off_requires_current_arp", save: true, off: true, want: single},
		{name: "new_saved_off_preserves_table_on_error", save: true, off: true, missing: true, pending: true, wantReject: true, want: stale},
		{name: "multi_lan_does_not_choose_an_ambiguous_ip", save: true, off: true, multi: true, want: multiple},
		{name: "existing_off_does_not_require_current_arp", save: true, off: true, alreadyOff: true, missing: true, want: stale},
		{name: "static_off_does_not_require_current_arp", save: true, off: true, pinned: true, missing: true, want: stale},
		{name: "saved_recovery_does_not_require_current_arp", off: true, missing: true, firstConfig: true, want: empty},
		{name: "unchanged_ingress_retains_table", save: true, missing: true, want: stale},
		{name: "blocked_startup", blocked: true, want: single},
		{name: "edited_lan", changedLAN: true, want: single},
		{name: "changed_eligible_interfaces", changedPlan: true, want: single},
		{name: "neighbor_update_pending", pending: true, want: single},
		{name: "bound_client_fence_pending", fenced: true, want: single},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "synthetic-arp")
			if !tc.missing {
				require.NoError(t, os.WriteFile(path, []byte(arp), 0o600))
			}
			var log bytes.Buffer
			prev, next := &model.Config{}, &model.Config{}
			prev.LAN.Interface, next.LAN.Interface = "fixture-lan", "fixture-lan"
			if tc.changedLAN {
				prev.LAN.Interface = "fixture-previous"
			}
			if tc.firstConfig {
				prev = nil
			}
			if tc.multi {
				next.LAN.AdditionalInterfaces = []string{"fixture-other"}
			}
			if tc.off {
				next.Clients = []model.Client{{MAC: mac, Name: "updated name", Mode: model.ModeOff}}
				if tc.pinned {
					next.Clients[0].IP = "192.0.2.22"
				}
			}
			if tc.alreadyOff {
				prev.Clients = []model.Client{{MAC: mac, Name: "old name", Mode: model.ModeOff}}
			}
			ingress := []string{"fixture-lan"} // Secondary LAN is configured but currently ineligible.
			d := &Daemon{
				cfg: prev,
				deviceRuntime: deviceRuntime{
					neighbors:               stale,
					observedOwners:          map[netip.Addr]string{oldIP: mac},
					observedUntil:           time.Now().Add(time.Hour),
					neighborUpdatePending:   tc.pending,
					boundClientFencePending: tc.fenced,
				},
				interceptionRuntime: interceptionRuntime{plan: netfilter.Plan{Interfaces: ingress}},
				opt:                 Options{ARPPath: path, WatchInterval: time.Hour},
				log:                 slog.New(slog.NewTextHandler(&log, nil)),
			}
			d.journalClients.Store(&clientSnapshot{
				observedUntil: d.observedUntil,
				owners:        map[netip.Addr]clientIdentity{oldIP: {manual: "old owner"}},
			})
			if tc.changedPlan {
				d.plan.Interfaces = []string{"fixture-previous"}
			}
			if tc.blocked {
				d.apply.startupBlocked = make(chan struct{})
			}

			d.mu.Lock()
			err := d.refreshApplyNeighborsLocked(next, ingress, tc.save)
			d.mu.Unlock()
			if tc.wantReject {
				assert.ErrorContains(t, err, "set a static IPv4 address", "missing ARP did not reject a new saved MAC-only exclusion safely: log=%q", log.String())
				assert.Contains(t, log.String(), "ARP read failed during device Apply", "missing ARP did not reject a new saved MAC-only exclusion safely: err=%v", err)
				assert.NotContains(t, log.String(), path, "ARP path leaked into Apply diagnostics")
				if err != nil {
					assert.NotContains(t, err.Error(), path, "ARP path leaked into Apply diagnostics")
				}
			} else {
				assert.NoError(t, err, "neighbor refresh rejected %s", tc.name)
			}
			assert.Equal(t, tc.want, d.neighbors, "routing neighbor table")
			wantOldName := ""
			if reflect.DeepEqual(tc.want, stale) && !tc.wantReject {
				wantOldName = "old owner"
			}
			assert.Equal(t, wantOldName, d.clientName(oldIP), "journal owner")
		})
	}
}

func TestApplyTopologyEntryConfirmation(t *testing.T) {
	const consent = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const stale = `lan.confirmed_lans: confirmation for "br-work" is no longer current; reload interfaces and confirm again`
	const scopeConflict = "disable openwrt_scope before switching to nftables"
	for _, tt := range []struct {
		name                string
		save, stale, reject bool
		want                []string
		reason              string
	}{
		{name: "stale evidence precedes backend rejection", save: true, stale: true, reject: true, want: []string{"read"}, reason: stale},
		{name: "backend rejection follows confirmed authority", save: true, reject: true, want: []string{"read"}, reason: scopeConflict},
		{name: "confirmed snapshot supersedes startup snapshot", save: true, want: []string{"read", "route"}},
		{name: "saved activation uses startup snapshot", want: []string{"route"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, cfg := applyEntryFixture(t)
			cfg.Firewall.Backend = model.FirewallBackendNFTables
			cfg.Intercept.Mode = model.InterceptTProxy
			cfg.LAN.AdditionalInterfaces = []string{"br-work"}
			cfg.LAN.ConfirmedLANs = map[string]string{"br-work": consent}
			d.scopeMayExist = tt.reject
			d.apply.startupBlocked = make(chan struct{})
			startup := topology.Topology{PrimaryIfIndex: 12, Ingress: topology.IngressSelection{Interfaces: []string{"br-saved"}}}
			d.apply.startupTopology = &startup
			confirmed := topology.Topology{
				PrimaryIfIndex: 17,
				Ingress:        topology.IngressSelection{Interfaces: []string{"br-fixture", "br-work"}},
				LANConfirmationCandidates: map[string]string{
					"br-work": consent,
				},
			}
			if tt.stale {
				confirmed.LANConfirmationCandidates["br-work"] = strings.Repeat("b", 64)
			}
			var steps, rejected []string
			d.readTopology = func(*model.Config) (topology.Topology, error) {
				steps = append(steps, "read")
				return confirmed, nil
			}
			d.preflightTProxyRoute = func(netfilter.TProxyRoute) error {
				steps = append(steps, "route")
				return nil
			}
			got, err := prepareApplyTopologyEntry(t.Context(), d, cfg, tt.save, &rejected)
			want, pending := confirmed, &startup
			if tt.reason != "" {
				want = topology.Topology{}
				assert.EqualError(t, err, tt.reason)
				assert.Equal(t, []string{tt.reason}, rejected)
			} else {
				assert.NoError(t, err)
				assert.Empty(t, rejected)
				if !tt.save {
					want, pending = startup, nil
				}
			}
			assert.Equal(t, tt.want, steps)
			assert.Equal(t, want, got)
			if pending == nil {
				assert.Nil(t, d.apply.startupTopology)
			} else {
				assert.Same(t, pending, d.apply.startupTopology)
			}
			assert.Equal(t, tt.save, cfg.LAN.StrictIngress, "confirmation changed wrong snapshot")
			assert.False(t, d.Config().LAN.StrictIngress, "confirmation changed wrong snapshot")
		})
	}
}

func TestApplyTopologyEntryPreflight(t *testing.T) {
	const nft = model.FirewallBackendNFTables
	const ipt = model.FirewallBackendIPTables
	const routeStage = "preflight TPROXY policy routing"
	const scopeStage = "openwrt_scope requires nftables and the OpenWrt fw4 table"
	const topologyStage = "prepare runtime topology snapshot"
	const nativeRejection = `native SRS "fixture": native SRS file is missing or damaged; upload or fetch it again`
	failure := errors.New("fixture preflight detail")
	for _, tt := range []struct {
		name, from, to, stop, steps, rejection, stage string
		blocked, scope, redirect, fakeIP, noIngress   bool
		wantErr, otherCause                           error
	}{
		{name: "native route veto precedes cleanup", from: ipt, to: nft, blocked: true, stop: "route", steps: "topology route", wantErr: failure, rejection: routeStage, stage: routeStage},
		{name: "native route then cleanup without legacy readiness", from: ipt, to: nft, blocked: true, steps: "topology route cleanup"},
		{name: "native without eligible ingress checks legacy retirement", from: ipt, to: nft, blocked: true, noIngress: true, steps: "topology route cleanup"},
		{name: "native legacy retirement veto precedes cleanup", from: ipt, to: nft, blocked: true, noIngress: true, stop: "route", steps: "topology route", wantErr: failure, rejection: routeStage, stage: routeStage},
		{name: "reverse legacy retirement veto precedes readiness", from: nft, to: ipt, blocked: true, noIngress: true, stop: "route", steps: "topology route", wantErr: failure, rejection: routeStage, stage: routeStage},
		{name: "native topology failure precedes cleanup", from: ipt, to: nft, blocked: true, stop: "topology", steps: "topology", wantErr: errProtectionPreflight, otherCause: failure, rejection: topologyStage, stage: topologyStage},
		{name: "native redirect does not inspect policy route", from: ipt, to: nft, redirect: true, steps: "topology"},
		{name: "reverse route veto precedes readiness", from: nft, to: ipt, blocked: true, stop: "route", steps: "topology route", wantErr: failure, rejection: routeStage, stage: routeStage},
		{name: "reverse defers cleanup", from: nft, to: ipt, blocked: true, steps: "topology route readiness"},
		{name: "reverse redirect defers cleanup without a route check", from: nft, to: ipt, blocked: true, redirect: true, steps: "topology"},
		{name: "unblocked legacy leaves cleanup alone", from: ipt, to: ipt, steps: "readiness topology"},
		{name: "blocked legacy cleans before scope and readiness", from: ipt, to: ipt, blocked: true, scope: true, steps: "cleanup scope readiness topology"},
		{name: "cleanup failure is not a rejection audit", from: ipt, to: ipt, blocked: true, scope: true, stop: "cleanup", steps: "cleanup", wantErr: failure},
		{name: "missing SRS stops before scope", from: ipt, to: ipt, blocked: true, scope: true, stop: "srs", steps: "cleanup", wantErr: ErrNativeSRSMissing, rejection: nativeRejection, stage: "native SRS preflight"},
		{name: "scope veto precedes readiness", from: ipt, to: ipt, blocked: true, scope: true, stop: "scope", steps: "cleanup scope", wantErr: failure, rejection: scopeStage, stage: scopeStage},
		{name: "unavailable readiness stops before topology", from: ipt, to: ipt, scope: true, stop: "readiness", steps: "scope readiness", rejection: "TPROXY interception is unavailable (fixture unavailable)"},
		{name: "request canceled during readiness", from: ipt, to: ipt, stop: "cancel", steps: "readiness", wantErr: context.Canceled},
		{name: "daemon stopped during readiness", from: ipt, to: ipt, stop: "shutdown", steps: "readiness", wantErr: errDaemonStopping},
		{name: "read failure retains cause but hides detail", from: ipt, to: ipt, stop: "topology", steps: "readiness topology", wantErr: errProtectionPreflight, otherCause: failure, rejection: topologyStage},
		{name: "FakeIP requires eligible primary", from: ipt, to: ipt, fakeIP: true, stop: "primary", steps: "readiness topology", wantErr: errProtectionPreflight, rejection: topologyStage},
		{name: "FakeIP without an open address book", from: ipt, to: ipt, fakeIP: true, steps: "readiness topology"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, cfg := applyEntryFixture(t)
			d.cfg.Firewall.Backend, cfg.Firewall.Backend = tt.from, tt.to
			cfg.Intercept.Mode = model.InterceptTProxy
			if tt.redirect {
				cfg.Intercept.Mode = model.InterceptRedirect
			}
			if tt.blocked {
				d.apply.startupBlocked = make(chan struct{})
			}
			if tt.scope {
				cfg.OpenWrtScope = &model.OpenWrtScope{Ingress: "br-work"}
			}
			if tt.stop == "srs" {
				cfg.NativeRuleSets = []model.NativeRuleSet{{ID: "fixture", Digest: strings.Repeat("c", 64)}}
			}
			if tt.fakeIP {
				cfg.Groups = []model.Group{{Name: "FakeIP", Target: model.TargetDirect, FakeIP: true, Entries: []string{"fixture.example"}}}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runCtx, stop := context.WithCancel(t.Context())
			defer stop()
			d.runCtx = runCtx
			var steps, rejected []string
			step := func(name string) error {
				steps = append(steps, name)
				if name == tt.stop {
					return failure
				}
				return nil
			}
			cfg.Intercept.FWMark, cfg.Intercept.RouteTable = 0x4000, 121
			d.preflightTProxyRoute = func(route netfilter.TProxyRoute) error {
				want := netfilter.TProxyRoute{Mark: 0x4000, Table: 121, Interfaces: []string{"br-fixture"}}
				if tt.noIngress {
					want.Interfaces = []string{}
				}
				assert.Equal(t, want, route, "candidate route")
				return step("route")
			}
			d.routeReleasePending = true
			d.routeRelease = func() error { return step("cleanup") }
			d.opt.Firewall.Run = scopeRefreshRunnerFunc(func(_ context.Context, input, name string, args ...string) error {
				if input != "" || name != "nft" || !slices.Equal(args, []string{"list", "table", "inet", "fw4"}) {
					assert.Failf(t, "unexpected firewall operation", "%s %v", name, args)
					return failure
				}
				return step("scope")
			})
			d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
				err := step("readiness")
				switch tt.stop {
				case "cancel":
					cancel()
				case "shutdown":
					stop()
				}
				if err != nil {
					return kmods.TProxyReadiness{State: kmods.TProxyUnavailable, Reason: "fixture unavailable"}
				}
				return kmods.TProxyReadiness{State: kmods.TProxyReady}
			}
			snapshot := topology.Topology{PrimaryIfIndex: 19, Ingress: topology.IngressSelection{Interfaces: []string{"br-fixture"}}}
			if tt.noIngress {
				snapshot.Ingress.Interfaces = []string{}
			}
			if tt.stop == "primary" {
				snapshot.PrimaryIfIndex = 0
			}
			d.readTopology = func(*model.Config) (topology.Topology, error) { return snapshot, step("topology") }

			got, err := prepareApplyTopologyEntry(ctx, d, cfg, true, &rejected)
			want := snapshot
			var reasons []string
			if tt.rejection != "" {
				reasons = []string{tt.rejection}
			}
			if tt.wantErr != nil || tt.rejection != "" {
				want = topology.Topology{}
				assert.Error(t, err)
				if tt.wantErr != nil {
					assert.ErrorIs(t, err, tt.wantErr)
				}
				if tt.otherCause != nil {
					assert.ErrorIs(t, err, tt.otherCause)
				}
				if tt.stage != "" {
					assert.Equal(t, tt.stage, configFailureReason(err))
				}
				if tt.wantErr == nil {
					assert.EqualError(t, err, tt.rejection)
				}
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, strings.Fields(tt.steps), steps)
			assert.Equal(t, reasons, rejected)
			assert.Equal(t, want, got)
			wantPending := !slices.Contains(strings.Fields(tt.steps), "cleanup") || tt.stop == "cleanup"
			assert.Equal(t, wantPending, d.routeReleasePending, "residual route release pending")
		})
	}
}

func prepareApplyTopologyEntry(ctx context.Context, d *Daemon, cfg *model.Config, save bool, rejected *[]string) (topology.Topology, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.prepareApplyTopologyLocked(ctx, cfg, save, func(reason string) { *rejected = append(*rejected, reason) })
}
