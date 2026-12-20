package daemon

import (
	"bytes"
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
	if err := os.WriteFile(d.opt.RuleSetDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	d.readDirectSources = func() ([]DirectSourceAddress, error) {
		t.Error("unexpected inventory read")
		return nil, nil
	}
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{}, errApplyEntryTopology
	}
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		return kmods.TProxyReadiness{State: kmods.TProxyReady}
	}
	d.saveConfig = func(string, *model.Config) error {
		t.Error("pre-listener failure attempted to save a draft")
		return errors.New("unexpected save")
	}
	return d, d.Config()
}

type applyEntryRunner struct{ t *testing.T }

func (r applyEntryRunner) Run(_ context.Context, input, name string, args ...string) error {
	if input == "" && name == "nft" && slices.Equal(args, []string{"list", "table", "inet", "fw4"}) {
		return nil
	}
	r.t.Errorf("unexpected firewall operation: %s %v", name, args)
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
		if len(entries) != 0 {
			t.Errorf("unexpected audit: %+v", entries)
		}
		return
	}
	if len(entries) != 1 || entries[0].Actor != "fixture-user" || entries[0].Action != "Configuration rejected" ||
		entries[0].Target != "config" || entries[0].Result != "error" || entries[0].Details != reason+" (from 192.0.2.9)" {
		t.Errorf("audit must report only %q with request attribution, got %+v", reason, entries)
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
					t.Error("live source preflight escaped the configuration transaction")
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
			if want != nil && !errors.Is(err, want) || detail != "" && (err == nil || !strings.Contains(err.Error(), detail)) {
				t.Errorf("Apply error = %v, want %v or detail %q", err, want, detail)
			}
			if step == "starting" {
				if draft.LAN.Interface != "br0" || draft.Intercept.Mode != model.InterceptRedirect {
					t.Errorf("early rejection skipped draft defaults: lan=%q mode=%q", draft.LAN.Interface, draft.Intercept.Mode)
				}
				preset, ok := catalog.Find(presetID)
				if !ok {
					t.Fatalf("bundled preset %q is missing", presetID)
				}
				latest, _ := catalog.Update(model.Group{}, preset)
				group := draft.Groups[0]
				var revision string
				if group.Preset != nil {
					revision = group.Preset.Version
				}
				if revision != latest.Preset.Version || len(group.Entries) == 0 {
					t.Errorf("early rejection skipped catalog refresh: revision=%q entries=%d; want revision=%q and populated entries",
						revision, len(group.Entries), latest.Preset.Version)
				}
			}
			wantReads := 0
			if step == "source" {
				wantReads = 1
			}
			if inventoryReads != wantReads || topologyReads != 0 {
				t.Errorf("rejection reached the wrong preflight: inventory=%d topology=%d", inventoryReads, topologyReads)
			}
			expectApplyEntryRejection(t, d, reason)
			if live := d.Config(); live == nil && wantRevision != "" || live != nil && live.Revision != wantRevision {
				t.Errorf("rejection changed the accepted configuration: %+v", live)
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
			if want != nil && !errors.Is(err, want) || detail != "" && (err == nil || err.Error() != detail) {
				t.Errorf("Apply error = %v, want %v or message %q", err, want, detail)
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
			if want != nil && !errors.Is(err, want) || want == nil && (err == nil || err.Error() != reason) {
				t.Errorf("Apply error = %v, want %v or message %q", err, want, reason)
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
	if err := d.Apply(t.Context(), draft); !errors.Is(err, errApplyEntryTopology) {
		t.Fatalf("replacing a feed should discard its invalid old member before validation: %v", err)
	}
	if len(draft.Connections) != 0 || d.Config().Subscriptions[0].URL != "https://old.example/sub" {
		t.Fatal("subscription preparation retained the old member or committed the rejected draft")
	}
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
			t.Error("topology validation escaped the configuration transaction")
		}
		return topology.Topology{}, errApplyEntryTopology
	}
	if err := d.Apply(t.Context(), draft); !errors.Is(err, errApplyEntryTopology) {
		t.Fatalf("Apply returned %v, want topology failure", err)
	}
	if draft.LAN.StrictIngress || draft.Revision != "fixture:1" || staged == nil || !staged.LAN.StrictIngress {
		t.Fatal("rejected draft received the staged ingress decision or lost its base revision")
	}
	draft.LAN.AdditionalInterfaces[0] = "changed"
	draft.LAN.AdditionalWANs[0] = "changed"
	delete(draft.LAN.ConfirmedLANs, "br-work")
	draft.OpenWrtScope.DNSListen = "192.0.2.6:15354"
	if !slices.Equal(staged.LAN.AdditionalInterfaces, []string{"br-work"}) ||
		!slices.Equal(staged.LAN.AdditionalWANs, []string{"wan-fixture"}) || staged.LAN.ConfirmedLANs["br-work"] != digest ||
		staged.OpenWrtScope == nil || staged.OpenWrtScope.DNSListen != "192.0.2.5:15354" {
		t.Errorf("topology saw an Apply candidate aliased to the caller's LAN or scope data: %+v / %+v", staged.LAN, staged.OpenWrtScope)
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
	if err != nil {
		t.Fatal(err)
	}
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
	if !errors.As(err, &rollback) || !errors.As(err, &publish) || publish.Path != d.opt.RuleSetDir ||
		errors.Is(err, errApplyEntryTopology) || errors.Is(err, ErrConfigNotSaved) || strings.Contains(err.Error(), d.opt.RuleSetDir) {
		t.Errorf("Apply must classify failed rollback while retaining the publication cause without revealing its path: %v", err)
	}
	if !slices.Equal(visited, []string{"br-replacement", priorLAN}) {
		t.Errorf("topology requests = %v, want draft then previous config", visited)
	}
	if live := d.Config(); live == nil || live.LAN.Interface != priorLAN || live.Revision != "fixture:1" ||
		!slices.Equal(d.NoTokenFrom(), []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}) ||
		draft.LAN.StrictIngress || draft.Revision != "fixture:1" {
		t.Errorf("failed Apply committed staged policy: active=%+v strict=%t revision=%s", live, draft.LAN.StrictIngress, draft.Revision)
	}
	if raw, err := os.ReadFile(d.opt.ConfigPath); err != nil || !bytes.Equal(raw, saved) {
		t.Errorf("failed Apply changed saved configuration: %v", err)
	}
}
