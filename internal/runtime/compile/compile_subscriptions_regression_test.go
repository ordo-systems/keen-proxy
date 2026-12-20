package compile

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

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
