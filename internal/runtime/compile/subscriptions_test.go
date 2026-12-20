package compile

import (
	"encoding/json"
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
