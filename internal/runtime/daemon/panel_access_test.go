package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A tokenless editor must not change panel access, even when a token holder
// changed it after the editor read the configuration.
func TestRestrictedApplyKeepsCommittedPanelAccess(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	base := quietConfig(t)
	base.API.NoTokenFrom = []string{"192.168.7.0/24"}
	require.NoError(t, d.Apply(t.Context(), base))
	read := d.Config().Clone()
	read.Revision = "" // Older clients send no revision.

	narrowed := d.Config().Clone()
	narrowed.API.NoTokenFrom = nil
	require.NoError(t, d.Apply(t.Context(), narrowed))
	restricted := RestrictPanelAccess(t.Context())
	require.ErrorIs(t, d.Apply(restricted, read), ErrPanelAccess, "tokenless Apply over a newer panel access change")
	require.Empty(t, d.Config().API.NoTokenFrom, "tokenless Apply restored token-exempt networks")

	edit := d.Config().Clone()
	edit.Revision = ""
	edit.Groups = append(edit.Groups, model.Group{Name: "g", Target: model.TargetDirect, Entries: []string{"example.com"}})
	require.NoError(t, d.Apply(restricted, edit), "tokenless Apply without panel access changes")
	require.True(t, slices.ContainsFunc(d.Config().Groups, func(g model.Group) bool { return g.Name == "g" }), "tokenless routing change was not committed")
}

func TestRestrictedApplyKeepsCommittedDNSTargets(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	base := quietConfig(t)
	base.DNS.Route = "direct"
	base.DNS.Upstreams = []string{"127.0.0.1"}
	require.NoError(t, d.Apply(t.Context(), base))

	stale := d.Config()
	stale.Revision = "" // The authorization check also covers clients without revisions.
	next := d.Config()
	next.DNS.Upstreams = []string{"127.0.0.2"}
	require.NoError(t, d.Apply(t.Context(), next))

	ctx := RestrictPanelAccess(t.Context())
	require.ErrorIs(t, d.Apply(ctx, stale), ErrPanelAccess, "tokenless Apply would restore a removed DNS target")
	_, err := d.CheckDNS(ctx, stale)
	require.ErrorIs(t, err, ErrPanelAccess, "tokenless CheckDNS would probe a removed DNS target")
	require.Equal(t, next.DNS.Upstreams, d.Config().DNS.Upstreams, "the refused Apply changed the committed resolver")
}

func TestRestrictedApplyProtectsDNSClientIP(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	const recipient = "https://resolver.example"
	base := quietConfig(t)
	base.DNS.Route = "direct"
	base.DNS.Upstreams = []string{recipient}
	base.DNS.Bootstrap = map[string]string{"resolver.example": "127.0.0.1"}
	require.NoError(t, d.Apply(t.Context(), base))

	ctx := RestrictPanelAccess(t.Context())
	draft := d.Config()
	draft.Revision = ""
	draft.DNS.ClientIPUpstream = recipient
	require.ErrorIs(t, d.Apply(ctx, draft), ErrPanelAccess, "tokenless Apply enabling client IP forwarding")
	require.Empty(t, d.Config().DNS.ClientIPUpstream, "refused Apply enabled forwarding")
	require.NoError(t, d.Apply(t.Context(), draft), "Apply with management credentials denied")
	require.Equal(t, recipient, d.Config().DNS.ClientIPUpstream, "Apply with management credentials committed recipient")

	disable := d.Config()
	disable.DNS.ClientIPUpstream = ""
	require.NoError(t, d.Apply(ctx, disable), "tokenless Apply disabling client IP forwarding")
	require.Empty(t, d.Config().DNS.ClientIPUpstream, "Apply did not disable forwarding")
}

func TestRestrictedApplyProtectsFeedDestinationAndHWID(t *testing.T) {
	const local = "http://100.64.0.5:8080/feed"
	const public = "https://provider.invalid/feed"
	sub := func(raw string, hwid bool) model.Subscription {
		return model.Subscription{ID: "feed", Mode: model.SubscriptionAuto, URL: raw, SendHWID: hwid}
	}
	for _, tc := range []struct {
		name    string
		before  []model.Subscription
		after   model.Subscription
		refused bool
	}{
		{"new local literal", nil, sub(local, false), true},
		{"new public URL", nil, sub(public, false), false},
		{"new local IPv6 literal", nil, sub("http://[fe80::1%25eth0]:8080/feed", false), true},
		{"unchanged local and HWID", []model.Subscription{sub(local, true)}, sub(local, true), false},
		{"changed local path", []model.Subscription{sub(local, false)}, sub(local+"/next", false), true},
		{"change from local to public", []model.Subscription{sub(local, false)}, sub(public, false), false},
		{"enable HWID on existing URL", []model.Subscription{sub(public, false)}, sub(public, true), true},
		{"disable HWID on existing URL", []model.Subscription{sub(public, true)}, sub(public, false), false},
		{"carry HWID opt-in to a different URL", []model.Subscription{sub(public, true)}, sub(public+"/next", true), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := &model.Config{Subscriptions: tc.before}
			before.Defaults()
			after := before.Clone()
			after.Subscriptions = []model.Subscription{tc.after}
			after.Subscriptions[0].Name = "Updated label"
			err := CheckPanelAccess(RestrictPanelAccess(t.Context()), before, after)
			if tc.refused {
				require.ErrorIs(t, err, ErrPanelAccess, "tokenless Apply should be refused")
			} else {
				require.NoError(t, err, "tokenless Apply should be allowed")
			}
			require.NoError(t, CheckPanelAccess(t.Context(), before, after), "Apply with management credentials denied")
		})
	}
}

func TestRestrictedApplyProtectsNativeRuleSets(t *testing.T) {
	const (
		catalogURL = "https://catalog.example/geosite.dat"
		altCatalog = "https://mirror.example/geosite.dat"
		feedURL    = "https://lists.example/feed.srs"
		altFeedURL = "https://lists.example/other.srs"
	)
	digestA := strings.Repeat("a", 64)
	digestB := strings.Repeat("b", 64)
	remote := model.NativeRuleSet{ID: "remote", Name: "Remote", Digest: digestA, URL: feedURL}
	upload := model.NativeRuleSet{ID: "upload", Name: "Upload", Digest: digestA}
	geo := model.NativeRuleSet{ID: "geo", Name: "GeoSite", Digest: digestA, URL: catalogURL, GeoSiteTags: "github"}

	for _, tc := range []struct {
		name    string
		before  *model.Config
		mutate  func(*model.Config)
		refused bool
	}{
		{
			name:   "add new remote SRS source",
			before: &model.Config{},
			mutate: func(c *model.Config) {
				c.NativeRuleSets = []model.NativeRuleSet{remote}
			},
			refused: true,
		},
		{
			name:   "add new upload SRS source",
			before: &model.Config{},
			mutate: func(c *model.Config) {
				c.NativeRuleSets = []model.NativeRuleSet{upload}
			},
			refused: true,
		},
		{
			name:   "add new GeoSite selection",
			before: &model.Config{GeoSiteURL: catalogURL},
			mutate: func(c *model.Config) {
				c.NativeRuleSets = []model.NativeRuleSet{geo}
			},
			refused: true,
		},
		{
			name:   "retarget existing remote source URL",
			before: &model.Config{NativeRuleSets: []model.NativeRuleSet{remote}},
			mutate: func(c *model.Config) {
				c.NativeRuleSets[0].URL = altFeedURL
			},
			refused: true,
		},
		{
			name:   "attach URL to existing upload source",
			before: &model.Config{NativeRuleSets: []model.NativeRuleSet{upload}},
			mutate: func(c *model.Config) {
				c.NativeRuleSets[0].URL = feedURL
			},
			refused: true,
		},
		{
			name:   "remove URL from existing remote source",
			before: &model.Config{NativeRuleSets: []model.NativeRuleSet{remote}},
			mutate: func(c *model.Config) {
				c.NativeRuleSets[0].URL = ""
			},
			refused: true,
		},
		{
			name:   "change existing GeoSite selection tags",
			before: &model.Config{GeoSiteURL: catalogURL, NativeRuleSets: []model.NativeRuleSet{geo}},
			mutate: func(c *model.Config) {
				c.NativeRuleSets[0].GeoSiteTags = "github,openai"
			},
			refused: true,
		},
		{
			name:   "clear GeoSite tags on existing selection",
			before: &model.Config{GeoSiteURL: catalogURL, NativeRuleSets: []model.NativeRuleSet{geo}},
			mutate: func(c *model.Config) {
				c.NativeRuleSets[0].GeoSiteTags = ""
			},
			refused: true,
		},
		{
			name:   "add GeoSite tags to existing remote source",
			before: &model.Config{GeoSiteURL: feedURL, NativeRuleSets: []model.NativeRuleSet{remote}},
			mutate: func(c *model.Config) {
				c.NativeRuleSets[0].GeoSiteTags = "github"
			},
			refused: true,
		},
		{
			name:   "set new GeoSite catalog URL",
			before: &model.Config{},
			mutate: func(c *model.Config) {
				c.GeoSiteURL = catalogURL
			},
			refused: true,
		},
		{
			name:   "change existing GeoSite catalog URL",
			before: &model.Config{GeoSiteURL: catalogURL},
			mutate: func(c *model.Config) {
				c.GeoSiteURL = altCatalog
			},
			refused: true,
		},
		{
			name:   "reorder unchanged sources",
			before: &model.Config{GeoSiteURL: catalogURL, NativeRuleSets: []model.NativeRuleSet{remote, geo, upload}},
			mutate: func(c *model.Config) {
				c.NativeRuleSets = []model.NativeRuleSet{upload, geo, remote}
			},
			refused: false,
		},
		{
			name:   "refreshed digest and renamed label on existing source",
			before: &model.Config{NativeRuleSets: []model.NativeRuleSet{remote}},
			mutate: func(c *model.Config) {
				c.NativeRuleSets[0].Digest = digestB
				c.NativeRuleSets[0].Name = "Renamed feed"
			},
			refused: false,
		},
		{
			name:   "remove existing source and clear unused catalog URL",
			before: &model.Config{GeoSiteURL: catalogURL, NativeRuleSets: []model.NativeRuleSet{remote, geo}},
			mutate: func(c *model.Config) {
				c.GeoSiteURL = ""
				c.NativeRuleSets = []model.NativeRuleSet{remote}
			},
			refused: false,
		},
		{
			name:   "normal routing edit referencing existing committed source",
			before: &model.Config{NativeRuleSets: []model.NativeRuleSet{remote}},
			mutate: func(c *model.Config) {
				c.Groups = append(c.Groups, model.Group{Name: "g", Target: model.TargetDirect, NativeRuleSets: []string{remote.ID}})
			},
			refused: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := tc.before.Clone()
			before.Defaults()
			after := before.Clone()
			tc.mutate(after)
			err := CheckPanelAccess(RestrictPanelAccess(t.Context()), before, after)
			if tc.refused {
				require.ErrorIs(t, err, ErrPanelAccess, "tokenless Apply should be refused")
			} else {
				require.NoError(t, err, "tokenless Apply should be allowed")
			}
			require.NoError(t, CheckPanelAccess(t.Context(), before, after), "Apply with management credentials denied")
		})
	}
}

// A raw sing-box object reaches the engine unchanged, so its file options make
// the root daemon read local files. A tokenless Apply must not add one.
func TestRestrictedApplyRefusesRawProfileFile(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	require.NoError(t, d.Apply(t.Context(), quietConfig(t)))
	const content = "local-file-content-marker"
	path := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	draft := d.Config()
	draft.Revision = ""
	draft.Connections = append(draft.Connections, model.Connection{ID: "raw", Type: model.ConnSingBox, Outbound: map[string]any{
		"type": "trojan", "server": "192.0.2.1", "server_port": 443, "password": "p",
		"tls": map[string]any{"enabled": true, "server_name": "example.com", "certificate_path": path},
	}})
	err := d.Apply(RestrictPanelAccess(t.Context()), draft)
	require.ErrorIs(t, err, ErrPanelAccess, "tokenless Apply of a raw profile reading a local file")
	require.NotContains(t, err.Error(), content, "tokenless Apply leaked local file content")
	require.Empty(t, d.Config().Connections, "refused Apply committed connections")
}

// Enabling a previously disabled protected raw profile starts constructing it in
// the engine, so a tokenless Apply must be rejected before the engine starts.
func TestRestrictedApplyRefusesEnablingDisabledRawProfile(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	const content = "disabled-raw-file-marker"
	path := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	base := quietConfig(t)
	base.Connections = []model.Connection{{
		ID:       "raw",
		Type:     model.ConnSingBox,
		Disabled: true,
		Outbound: map[string]any{
			"type": "trojan", "server": "192.0.2.1", "server_port": 443, "password": "p",
			"tls": map[string]any{"enabled": true, "server_name": "example.com", "certificate_path": path},
		},
	}}
	require.NoError(t, d.Apply(t.Context(), base))
	draft := d.Config()
	draft.Revision = ""
	draft.Connections[0].Disabled = false
	err := d.Apply(RestrictPanelAccess(t.Context()), draft)
	require.ErrorIs(t, err, ErrPanelAccess, "tokenless Apply enabling disabled raw profile")
	require.NotContains(t, err.Error(), content, "tokenless Apply leaked local file content")
	got := d.Config().Connections
	require.Len(t, got, 1, "refused Apply changed saved profile state: %+v", got)
	require.True(t, got[0].Disabled, "refused Apply changed saved profile state: %+v", got)
}

// Token-exempt editors may keep approved raw objects and add profiles that the
// subscription allowlist can rebuild unchanged. Anything else needs the token.
func TestRestrictedApplyProtectsRawProfiles(t *testing.T) {
	approved := map[string]any{
		"type": "trojan", "server": "192.0.2.1", "server_port": 443, "password": "p",
		"tls": map[string]any{"enabled": true, "certificate_path": "/etc/ssl/ca.pem"},
	}
	// The applied YAML and draft JSON use different number types.
	decode := func(raw string) map[string]any {
		t.Helper()
		var out map[string]any
		require.NoError(t, json.Unmarshal([]byte(raw), &out))
		return out
	}
	raw := func(id string, outbound map[string]any) model.Connection {
		return model.Connection{ID: id, Type: model.ConnSingBox, Outbound: outbound}
	}
	vless := `{"type":"vless","server":"192.0.2.2","server_port":443,"uuid":"00000000-0000-4000-8000-000000000000",
		"tls":{"enabled":true,"server_name":"example.com","utls":{"enabled":true,"fingerprint":"chrome"}}}`
	for _, tc := range []struct {
		name    string
		after   []model.Connection
		refused bool
	}{
		{"unchanged approved object", []model.Connection{raw("keep", decode(`{"type":"trojan","server":"192.0.2.1","server_port":443,"password":"p","tls":{"enabled":true,"certificate_path":"/etc/ssl/ca.pem"}}`))}, false},
		{"removed approved object", nil, false},
		{"allowlisted outbound", []model.Connection{raw("keep", approved), raw("manual", decode(vless))}, false},
		{"router interface", []model.Connection{raw("keep", approved), raw("wan", map[string]any{"type": "direct", "bind_interface": "eth3"})}, false},
		{"new certificate path", []model.Connection{raw("keep", approved), raw("new", decode(`{"type":"trojan","server":"192.0.2.3","server_port":443,"password":"p","tls":{"enabled":true,"certificate_path":"/etc/shadow"}}`))}, true},
		{"changed certificate path", []model.Connection{raw("keep", decode(`{"type":"trojan","server":"192.0.2.1","server_port":443,"password":"p","tls":{"enabled":true,"certificate_path":"/etc/shadow"}}`))}, true},
		{"new ECH config path", []model.Connection{raw("keep", approved), raw("new", decode(`{"type":"vless","server":"192.0.2.3","server_port":443,"uuid":"00000000-0000-4000-8000-000000000000","tls":{"enabled":true,"ech":{"enabled":true,"config_path":"/etc/shadow"}}}`))}, true},
		{"new outbound outside the allowlist", []model.Connection{raw("keep", approved), raw("tor", map[string]any{"type": "tor", "executable_path": "/bin/sh"})}, true},
		{"new endpoint", []model.Connection{raw("keep", approved), {ID: "ep", Type: model.ConnSingBox, Endpoint: map[string]any{"type": "wireguard", "private_key": "k"}}}, true},
		{"approved object moved to another ID", []model.Connection{raw("moved", approved)}, true},
		{"detached feed member", []model.Connection{raw("keep", approved), raw("member", decode(`{"type":"trojan","server":"192.0.2.4","server_port":443,"password":"p","tls":{"enabled":true,"certificate_path":"/etc/shadow"}}`))}, true},
		{"disabling approved object", []model.Connection{{ID: "keep", Type: model.ConnSingBox, Disabled: true, Outbound: approved}}, false},
		{"keeping disabled approved object disabled", []model.Connection{{ID: "dormant", Type: model.ConnSingBox, Disabled: true, Outbound: approved}}, false},
		{"enabling disabled approved object", []model.Connection{{ID: "dormant", Type: model.ConnSingBox, Disabled: false, Outbound: approved}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := &model.Config{
				Subscriptions: []model.Subscription{{ID: "feed", Mode: model.SubscriptionAuto, URL: "https://provider.invalid/feed"}},
				Connections: []model.Connection{
					raw("keep", approved),
					{ID: "dormant", Type: model.ConnSingBox, Disabled: true, Outbound: approved},
					{ID: "member", Type: model.ConnSingBox, Subscription: "feed", Outbound: decode(`{"type":"trojan","server":"192.0.2.4","server_port":443,"password":"p","tls":{"enabled":true,"certificate_path":"/etc/shadow"}}`)},
				},
			}
			before.Defaults()
			after := before.Clone()
			after.Connections = tc.after
			err := CheckPanelAccess(RestrictPanelAccess(t.Context()), before, after)
			if tc.refused {
				require.ErrorIs(t, err, ErrPanelAccess, "tokenless Apply should be refused")
			} else {
				require.NoError(t, err, "tokenless Apply should be allowed")
			}
			require.NoError(t, CheckPanelAccess(t.Context(), before, after), "Apply with management credentials denied")
		})
	}
}

func TestRestrictedDaemonApplyProtectsNativeRuleSets(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	base := quietConfig(t)
	d := newMemoryDaemon(t, writeSavedConfig(t, base), &gateRunner{})
	t.Cleanup(d.shutdown)
	require.NoError(t, d.Apply(ctx, base))

	digestA, err := d.StageNativeSRS(ctx, nativeSRSFixture(t, "a.example"))
	require.NoError(t, err)
	digestB, err := d.StageNativeSRS(ctx, nativeSRSFixture(t, "b.example"))
	require.NoError(t, err)

	initial := d.Config().Clone()
	initial.NativeRuleSets = []model.NativeRuleSet{
		{ID: "feed-a", Name: "Feed A", Digest: digestA, URL: "https://lists.example/a.srs"},
	}
	require.NoError(t, d.Apply(ctx, initial))
	committedRev := d.Config().Revision
	restricted := RestrictPanelAccess(ctx)

	addNew := d.Config().Clone()
	addNew.NativeRuleSets = append(addNew.NativeRuleSets, model.NativeRuleSet{
		ID: "feed-b", Name: "Feed B", Digest: digestB, URL: "https://lists.example/b.srs",
	})
	require.ErrorIs(t, d.Apply(restricted, addNew), ErrPanelAccess, "tokenless Apply adding native SRS source")
	got := d.Config()
	require.Equal(t, committedRev, got.Revision, "refused add changed committed state")
	require.Len(t, got.NativeRuleSets, 1, "refused add changed committed state")

	retarget := d.Config().Clone()
	retarget.NativeRuleSets[0].URL = "https://lists.example/retarget.srs"
	require.ErrorIs(t, d.Apply(restricted, retarget), ErrPanelAccess, "tokenless Apply retargeting native SRS source")
	got = d.Config()
	require.Equal(t, committedRev, got.Revision, "refused retarget changed committed state")
	require.Equal(t, "https://lists.example/a.srs", got.NativeRuleSets[0].URL, "refused retarget changed committed state")

	routingEdit := d.Config().Clone()
	routingEdit.Groups = append(routingEdit.Groups, model.Group{
		Name: "Split", Target: model.TargetDirect, NativeRuleSets: []string{"feed-a"},
	})
	require.NoError(t, d.Apply(restricted, routingEdit), "tokenless routing edit with unchanged native SRS source")

	withToken := d.Config().Clone()
	withToken.NativeRuleSets = append(withToken.NativeRuleSets, model.NativeRuleSet{
		ID: "feed-b", Name: "Feed B", Digest: digestB, URL: "https://lists.example/b.srs",
	})
	require.NoError(t, d.Apply(ctx, withToken), "privileged Apply adding native SRS source")
	require.Len(t, d.Config().NativeRuleSets, 2, "privileged Apply did not commit new source")
}

func TestPanelAccessConfigurationComparison(t *testing.T) {
	firstFingerprint, nextFingerprint := strings.Repeat("a", 64), strings.Repeat("b", 64)
	newConfig := func() *model.Config {
		return &model.Config{
			API: model.API{Listen: ":8086", NoTokenFrom: []string{"192.0.2.0/24"}},
			LAN: model.LAN{ConfirmedLANs: map[string]string{"test-lan": firstFingerprint}},
			Groups: []model.Group{{
				Name: "test-group", Target: model.TargetDirect, Entries: []string{"old.example.invalid"},
			}},
		}
	}

	for _, tc := range []struct {
		name string
		edit func(*model.Config)
		want error
	}{
		{"ordinary_routing_edit", func(c *model.Config) {
			c.Groups[0].Entries[0] = "new.example.invalid"
		}, nil},
		{"explicit_default_journal_level", func(c *model.Config) {
			c.System.LogLevel = "info"
		}, nil},
		{"change_journal_level", func(c *model.Config) {
			c.System.LogLevel = "silent"
		}, ErrPanelAccess},
		{"change_panel_listener", func(c *model.Config) {
			c.API.Listen = ":8087"
		}, ErrPanelAccess},
		{"add_lan_confirmation", func(c *model.Config) {
			c.LAN.ConfirmedLANs["new-test-lan"] = nextFingerprint
		}, ErrPanelAccess},
		{"change_lan_confirmation", func(c *model.Config) {
			c.LAN.ConfirmedLANs["test-lan"] = nextFingerprint
		}, ErrPanelAccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current, draft := newConfig(), newConfig()
			wantCurrent, wantDraft := newConfig(), newConfig()
			tc.edit(draft)
			tc.edit(wantDraft)

			err := CheckPanelAccess(RestrictPanelAccess(t.Context()), current, draft)
			if tc.want == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, tc.want)
			}
			assert.Equal(t, wantCurrent, current, "CheckPanelAccess changed the current configuration")
			assert.Equal(t, wantDraft, draft, "CheckPanelAccess changed the draft configuration")
		})
	}
}
