package daemon

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// A tokenless editor must not change panel access, even when a token holder
// changed it after the editor read the configuration.
func TestRestrictedApplyKeepsCommittedPanelAccess(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	base := quietConfig(t)
	base.API.NoTokenFrom = []string{"192.168.7.0/24"}
	if err := d.Apply(t.Context(), base); err != nil {
		t.Fatal(err)
	}
	read := d.Config().Clone()
	read.Revision = "" // Older clients send no revision.

	narrowed := d.Config().Clone()
	narrowed.API.NoTokenFrom = nil
	if err := d.Apply(t.Context(), narrowed); err != nil {
		t.Fatal(err)
	}
	restricted := RestrictPanelAccess(t.Context())
	if err := d.Apply(restricted, read); !errors.Is(err, ErrPanelAccess) {
		t.Fatalf("tokenless Apply over a newer panel access change: %v", err)
	}
	if got := d.Config().API.NoTokenFrom; len(got) != 0 {
		t.Fatalf("tokenless Apply restored token-exempt networks: %v", got)
	}

	edit := d.Config().Clone()
	edit.Revision = ""
	edit.Groups = append(edit.Groups, model.Group{Name: "g", Target: model.TargetDirect, Entries: []string{"example.com"}})
	if err := d.Apply(restricted, edit); err != nil {
		t.Fatalf("tokenless Apply without panel access changes: %v", err)
	}
	if !slices.ContainsFunc(d.Config().Groups, func(g model.Group) bool { return g.Name == "g" }) {
		t.Fatal("tokenless routing change was not committed")
	}
}

func TestRestrictedApplyKeepsCommittedDNSTargets(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	base := quietConfig(t)
	base.DNS.Route = "direct"
	base.DNS.Upstreams = []string{"127.0.0.1"}
	if err := d.Apply(t.Context(), base); err != nil {
		t.Fatal(err)
	}

	stale := d.Config()
	stale.Revision = "" // The authorization check also covers clients without revisions.
	next := d.Config()
	next.DNS.Upstreams = []string{"127.0.0.2"}
	if err := d.Apply(t.Context(), next); err != nil {
		t.Fatal(err)
	}

	ctx := RestrictPanelAccess(t.Context())
	if err := d.Apply(ctx, stale); !errors.Is(err, ErrPanelAccess) {
		t.Fatalf("tokenless Apply would restore a removed DNS target: %v", err)
	}
	if _, err := d.CheckDNS(ctx, stale); !errors.Is(err, ErrPanelAccess) {
		t.Fatalf("tokenless CheckDNS would probe a removed DNS target: %v", err)
	}
	if got := d.Config().DNS.Upstreams; !slices.Equal(got, next.DNS.Upstreams) {
		t.Fatalf("the refused Apply changed the committed resolver: %v", got)
	}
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
	if err := d.Apply(t.Context(), base); err != nil {
		t.Fatal(err)
	}

	ctx := RestrictPanelAccess(t.Context())
	draft := d.Config()
	draft.Revision = ""
	draft.DNS.ClientIPUpstream = recipient
	if err := d.Apply(ctx, draft); !errors.Is(err, ErrPanelAccess) {
		t.Fatalf("tokenless Apply enabling client IP forwarding: %v", err)
	}
	if got := d.Config().DNS.ClientIPUpstream; got != "" {
		t.Fatalf("refused Apply enabled forwarding to %q", got)
	}
	if err := d.Apply(t.Context(), draft); err != nil {
		t.Fatalf("Apply with management credentials denied: %v", err)
	}
	if got := d.Config().DNS.ClientIPUpstream; got != recipient {
		t.Fatalf("Apply with management credentials committed recipient %q, want %q", got, recipient)
	}

	disable := d.Config()
	disable.DNS.ClientIPUpstream = ""
	if err := d.Apply(ctx, disable); err != nil {
		t.Fatalf("tokenless Apply disabling client IP forwarding: %v", err)
	}
	if got := d.Config().DNS.ClientIPUpstream; got != "" {
		t.Fatalf("Apply did not disable forwarding to %q", got)
	}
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
			if err := CheckPanelAccess(RestrictPanelAccess(t.Context()), before, after); (err != nil) != tc.refused ||
				err != nil && !errors.Is(err, ErrPanelAccess) {
				t.Fatalf("tokenless Apply refusal = %t, want %t: %v", err != nil, tc.refused, err)
			}
			if err := CheckPanelAccess(t.Context(), before, after); err != nil {
				t.Fatalf("Apply with management credentials denied: %v", err)
			}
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
			if err := CheckPanelAccess(RestrictPanelAccess(t.Context()), before, after); (err != nil) != tc.refused ||
				err != nil && !errors.Is(err, ErrPanelAccess) {
				t.Fatalf("tokenless Apply refusal = %t, want %t: %v", err != nil, tc.refused, err)
			}
			if err := CheckPanelAccess(t.Context(), before, after); err != nil {
				t.Fatalf("Apply with management credentials denied: %v", err)
			}
		})
	}
}

func TestRestrictedDaemonApplyProtectsNativeRuleSets(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	base := quietConfig(t)
	d := newMemoryDaemon(t, writeSavedConfig(t, base), &gateRunner{})
	t.Cleanup(d.shutdown)
	if err := d.Apply(ctx, base); err != nil {
		t.Fatal(err)
	}

	digestA, err := d.StageNativeSRS(ctx, nativeSRSFixture(t, "a.example"))
	if err != nil {
		t.Fatal(err)
	}
	digestB, err := d.StageNativeSRS(ctx, nativeSRSFixture(t, "b.example"))
	if err != nil {
		t.Fatal(err)
	}

	initial := d.Config().Clone()
	initial.NativeRuleSets = []model.NativeRuleSet{
		{ID: "feed-a", Name: "Feed A", Digest: digestA, URL: "https://lists.example/a.srs"},
	}
	if err := d.Apply(ctx, initial); err != nil {
		t.Fatal(err)
	}
	committedRev := d.Config().Revision
	restricted := RestrictPanelAccess(ctx)

	addNew := d.Config().Clone()
	addNew.NativeRuleSets = append(addNew.NativeRuleSets, model.NativeRuleSet{
		ID: "feed-b", Name: "Feed B", Digest: digestB, URL: "https://lists.example/b.srs",
	})
	if err := d.Apply(restricted, addNew); !errors.Is(err, ErrPanelAccess) {
		t.Fatalf("tokenless Apply adding native SRS source: %v", err)
	}
	if got := d.Config(); got.Revision != committedRev || len(got.NativeRuleSets) != 1 {
		t.Fatalf("refused add changed committed state: rev=%q sources=%+v", got.Revision, got.NativeRuleSets)
	}

	retarget := d.Config().Clone()
	retarget.NativeRuleSets[0].URL = "https://lists.example/retarget.srs"
	if err := d.Apply(restricted, retarget); !errors.Is(err, ErrPanelAccess) {
		t.Fatalf("tokenless Apply retargeting native SRS source: %v", err)
	}
	if got := d.Config(); got.Revision != committedRev || got.NativeRuleSets[0].URL != "https://lists.example/a.srs" {
		t.Fatalf("refused retarget changed committed state: rev=%q sources=%+v", got.Revision, got.NativeRuleSets)
	}

	routingEdit := d.Config().Clone()
	routingEdit.Groups = append(routingEdit.Groups, model.Group{
		Name: "Split", Target: model.TargetDirect, NativeRuleSets: []string{"feed-a"},
	})
	if err := d.Apply(restricted, routingEdit); err != nil {
		t.Fatalf("tokenless routing edit with unchanged native SRS source: %v", err)
	}

	withToken := d.Config().Clone()
	withToken.NativeRuleSets = append(withToken.NativeRuleSets, model.NativeRuleSet{
		ID: "feed-b", Name: "Feed B", Digest: digestB, URL: "https://lists.example/b.srs",
	})
	if err := d.Apply(ctx, withToken); err != nil {
		t.Fatalf("privileged Apply adding native SRS source: %v", err)
	}
	if len(d.Config().NativeRuleSets) != 2 {
		t.Fatalf("privileged Apply did not commit new source: %+v", d.Config().NativeRuleSets)
	}
}
