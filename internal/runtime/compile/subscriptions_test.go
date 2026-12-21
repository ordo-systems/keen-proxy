package compile

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func subscriptionCompileConfig() *model.Config {
	c := &model.Config{}
	c.Subscriptions = []model.Subscription{{ID: "feed", Name: "Feed", URL: "https://provider.example/sub", Mode: model.SubscriptionAuto}}
	c.Connections = []model.Connection{
		{ID: "feed-aaa", Name: "A", Type: model.ConnLink, Link: "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls#A", Subscription: "feed"},
		{ID: "feed-bbb", Name: "B", Type: model.ConnLink, Link: "trojan://pw@b.example:443#B", Subscription: "feed"},
	}
	c.Defaults()
	return c
}

func compiledOutbounds(t *testing.T, out Output) []map[string]any {
	t.Helper()
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	require.NoError(t, json.Unmarshal(out.SingBox, &doc))
	return doc.Outbounds
}

// A subscription-only configuration must serve full-mode devices: the client
// class targets the subscription selector, and no per-member classes exist.
func TestSubscriptionOnlyFullMode(t *testing.T) {
	c := subscriptionCompileConfig()
	c.Clients = []model.Client{{Name: "Phone", MAC: "02:00:00:00:00:10", Mode: model.ModeFull, Target: "feed"}}
	require.NoError(t, c.Validate())
	out, err := Compile(Input{Config: c, RuleSetDir: t.TempDir()})
	require.NoError(t, err)
	require.Contains(t, out.RuleSets, FullClientRuleSetFilename("feed"), "subscription client class missing")
	for _, id := range c.SubscriptionMembers("feed") {
		assert.NotContains(t, out.RuleSets, FullClientRuleSetFilename(id), "member client class must not exist: %s", id)
	}
	var doc struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	require.NoError(t, json.Unmarshal(out.SingBox, &doc))
	found := false
	for _, rule := range doc.Route.Rules {
		sets, _ := rule["rule_set"].([]any)
		if len(sets) == 1 && sets[0] == "clients-full-feed" && rule["outbound"] == "subscription-feed" {
			found = true
		}
	}
	assert.True(t, found, "full-mode client does not route through the subscription selector")
}

// Members of a disabled feed compile to block stubs: no transport starts and
// the selector blocks instead of silently using another exit.
func TestDisabledFeedMembersBlock(t *testing.T) {
	c := subscriptionCompileConfig()
	c.Subscriptions[0].Disabled = true
	out, err := Compile(Input{Config: c, RuleSetDir: t.TempDir()})
	require.NoError(t, err)
	for _, o := range compiledOutbounds(t, out) {
		if o["tag"] == "feed-aaa" {
			assert.Equal(t, "selector", o["type"], "disabled feed member compiled as %v", o["type"])
		}
	}
	if assert.Len(t, out.Subscriptions, 1, "disabled feed must block: %+v", out.Subscriptions) {
		assert.Equal(t, []string{model.TargetBlock}, out.Subscriptions[0].Members, "disabled feed must block: %+v", out.Subscriptions)
	}
}

// A disabled manual selection blocks until another server is chosen.
func TestDisabledManualSelectionBlocks(t *testing.T) {
	c := subscriptionCompileConfig()
	c.Subscriptions[0].Mode = model.SubscriptionManual
	c.Subscriptions[0].Selected = "feed-aaa"
	c.Connections[0].Disabled = true
	out, err := Compile(Input{Config: c, RuleSetDir: t.TempDir()})
	require.NoError(t, err)
	sc := out.Subscriptions[0]
	require.Equal(t, []string{model.TargetBlock}, sc.Members, "disabled manual selection must block: %+v", sc)
	assert.Equal(t, model.TargetBlock, sc.DefaultMember(), "default member")
	for _, o := range compiledOutbounds(t, out) {
		if o["tag"] == "subscription-feed" {
			obs, _ := o["outbounds"].([]any)
			assert.Equal(t, []any{model.TargetBlock}, obs, "selector must offer only block: %v", o)
			assert.Equal(t, model.TargetBlock, o["default"], "selector default")
		}
	}
}

func TestLostManualPinBlocksUntilExplicitSelection(t *testing.T) {
	cfg := subscriptionCompileConfig()
	sub := &cfg.Subscriptions[0]
	sub.Mode, sub.SelectionRequired = model.SubscriptionManual, true
	dir := t.TempDir()
	for _, want := range []string{model.TargetBlock, "feed-bbb"} {
		require.NoError(t, cfg.Validate())
		out, err := Compile(Input{Config: cfg, RuleSetDir: dir})
		require.NoError(t, err)
		sc := out.Subscriptions[0]
		require.Equal(t, want, sc.DefaultMember(), "runtime default")
		if want == model.TargetBlock {
			require.Equal(t, []string{model.TargetBlock}, sc.Members, "lost manual pin allows another exit")
		}
		sub.Selected, sub.SelectionRequired = "feed-bbb", false
	}
}

func TestCompileSubscriptionsRegression(t *testing.T) {
	const feedURL = "https://provider.invalid/feed"
	cfg := &model.Config{
		Subscriptions: []model.Subscription{
			{ID: "ordered", URL: feedURL, Mode: "manual", Selected: "o-primary", ManualBackups: []string{"o-a", "o-off", "o-z"}},
			{ID: "auto", URL: feedURL},
			{ID: "singleton", URL: feedURL, Mode: "manual", Selected: "s-primary", ManualBackups: []string{"s-off"}},
			{ID: "paused", URL: feedURL, Disabled: true},
			{ID: "empty", URL: feedURL},
			{ID: "required", URL: feedURL, Mode: "manual", SelectionRequired: true},
			{ID: "unavailable", URL: feedURL, Mode: "manual", Selected: "u-off", ManualBackups: []string{"u-ready"}},
			{ID: "no-backups", URL: feedURL, Mode: "manual", Selected: "n-primary"},
		},
		Networks: []model.Network{{Name: "Example", CIDR: "192.0.2.0/24", Mode: model.ModeFull, Target: "ordered"}},
	}
	for _, member := range []struct {
		id, feed string
		disabled bool
	}{
		{"o-z", "ordered", false},
		{"a-z", "auto", false},
		{"o-off", "ordered", true},
		{"o-primary", "ordered", false},
		{"a-a", "auto", false},
		{"o-a", "ordered", false},
		{"s-other", "singleton", false},
		{"s-off", "singleton", true},
		{"s-primary", "singleton", false},
		{"p-ready", "paused", false},
		{"r-ready", "required", false},
		{"u-off", "unavailable", true},
		{"u-ready", "unavailable", false},
		{"n-other", "no-backups", false},
		{"n-primary", "no-backups", false},
	} {
		cfg.Connections = append(cfg.Connections, model.Connection{
			ID: member.id, Subscription: member.feed, Disabled: member.disabled,
			Type: model.ConnLink, Link: "socks5://203.0.113.17:1080",
		})
	}
	cfg.Defaults()
	require.NoError(t, cfg.Validate())
	out, err := Compile(Input{Config: cfg})
	require.NoError(t, err)

	type selector struct {
		Tag       string   `json:"tag"`
		Type      string   `json:"type"`
		Members   []string `json:"outbounds"`
		Default   string   `json:"default"`
		Interrupt *bool    `json:"interrupt_exist_connections"`
	}
	type routeRule struct {
		Source   []string `json:"source_ip_cidr"`
		Outbound string   `json:"outbound"`
	}
	var doc struct {
		Outbounds []selector `json:"outbounds"`
		Route     struct {
			Rules []routeRule `json:"rules"`
		} `json:"route"`
	}
	require.NoError(t, json.Unmarshal(out.SingBox, &doc))
	var selectors []selector
	for _, ob := range doc.Outbounds {
		if strings.HasPrefix(ob.Tag, "subscription-") {
			selectors = append(selectors, ob)
		}
	}

	want := []struct {
		id, mode, selected, runtimeDefault string
		members, order                     []string
	}{
		{"ordered", "manual", "o-primary", "o-primary", []string{"o-z", "o-primary", "o-a"}, []string{"o-primary", "o-a", "o-z"}},
		{"auto", "auto", "", "a-z", []string{"a-z", "a-a"}, nil},
		// The daemon must receive this singleton even though other engine members exist.
		{"singleton", "manual", "s-primary", "s-primary", []string{"s-other", "s-primary"}, []string{"s-primary"}},
		{"paused", "auto", "", "block", []string{"block"}, nil},
		{"empty", "auto", "", "block", []string{"block"}, nil},
		{"required", "manual", "", "block", []string{"block"}, nil},
		{"unavailable", "manual", "u-off", "block", []string{"block"}, nil},
		{"no-backups", "manual", "n-primary", "n-primary", []string{"n-other", "n-primary"}, nil},
	}
	require.Len(t, out.Subscriptions, len(want))
	require.Len(t, selectors, len(want))
	for i, w := range want {
		t.Run(w.id, func(t *testing.T) {
			tag := "subscription-" + w.id
			chain := out.Subscriptions[i]
			expected := SubscriptionChain{ID: w.id, Tag: tag, Mode: w.mode, Selected: w.selected, Members: w.members, ManualOrder: w.order}
			assert.Equal(t, expected, chain)
			assert.Equal(t, w.runtimeDefault, chain.DefaultMember())
			ob := selectors[i]
			assert.Equal(t, tag, ob.Tag)
			assert.Equal(t, "selector", ob.Type)
			assert.Equal(t, w.members, ob.Members)
			assert.Equal(t, w.members[0], ob.Default)
			if assert.NotNil(t, ob.Interrupt, "engine selector must preserve existing sessions") {
				assert.False(t, *ob.Interrupt, "engine selector must preserve existing sessions")
			}
		})
	}
	assert.Contains(t, doc.Route.Rules, routeRule{Source: []string{"192.0.2.0/24"}, Outbound: "subscription-ordered"}, "full network route must target the subscription selector")

	t.Run("ownership", func(t *testing.T) {
		ordered, paused, empty := &out.Subscriptions[0], &out.Subscriptions[3], &out.Subscriptions[4]
		require.GreaterOrEqual(t, len(ordered.ManualOrder), 2, "missing members or manual order for ownership check")
		require.NotEmpty(t, ordered.Members, "missing members or manual order for ownership check")
		require.NotEmpty(t, paused.Members, "missing members or manual order for ownership check")
		ordered.Members[0] = "changed"
		assert.Equal(t, []string{"o-primary", "o-a", "o-z"}, ordered.ManualOrder, "changing engine members changed manual order")
		ordered.ManualOrder[1] = "changed"
		assert.Equal(t, []string{"o-a", "o-off", "o-z"}, cfg.Subscriptions[0].ManualBackups, "changing manual order changed input backups")
		paused.Members[0] = "changed"
		assert.Equal(t, []string{"block"}, empty.Members, "changing the paused chain changed the empty chain")
		again, err := Compile(Input{Config: cfg})
		require.NoError(t, err)
		if assert.NotEmpty(t, again.Subscriptions) {
			assert.Equal(t, []string{"o-z", "o-primary", "o-a"}, again.Subscriptions[0].Members, "changing the first results affected recompilation")
			assert.Equal(t, []string{"o-primary", "o-a", "o-z"}, again.Subscriptions[0].ManualOrder, "changing the first results affected recompilation")
		}
	})
}
