package daemon

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/catalog"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
