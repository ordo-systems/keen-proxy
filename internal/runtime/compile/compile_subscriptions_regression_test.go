package compile

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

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
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	out, err := Compile(Input{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}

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
	if err := json.Unmarshal(out.SingBox, &doc); err != nil {
		t.Fatal(err)
	}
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
	if len(out.Subscriptions) != len(want) || len(selectors) != len(want) {
		t.Fatalf("got %d subscription chains and %d engine selectors, want %d each", len(out.Subscriptions), len(selectors), len(want))
	}
	for i, w := range want {
		t.Run(w.id, func(t *testing.T) {
			tag := "subscription-" + w.id
			chain := out.Subscriptions[i]
			expected := SubscriptionChain{ID: w.id, Tag: tag, Mode: w.mode, Selected: w.selected, Members: w.members, ManualOrder: w.order}
			if !reflect.DeepEqual(chain, expected) {
				t.Errorf("chain = %+v, want %+v", chain, expected)
			}
			if got := chain.DefaultMember(); got != w.runtimeDefault {
				t.Errorf("runtime default = %q, want %q", got, w.runtimeDefault)
			}
			ob := selectors[i]
			if ob.Tag != tag || ob.Type != "selector" || !slices.Equal(ob.Members, w.members) || ob.Default != w.members[0] || ob.Interrupt == nil || *ob.Interrupt {
				t.Errorf("engine selector = %+v, want %s over %v, default %s, preserving existing sessions", ob, tag, w.members, w.members[0])
			}
		})
	}
	if !slices.ContainsFunc(doc.Route.Rules, func(r routeRule) bool {
		return slices.Equal(r.Source, []string{"192.0.2.0/24"}) && r.Outbound == "subscription-ordered"
	}) {
		t.Error("full network route must target the subscription selector")
	}

	t.Run("ownership", func(t *testing.T) {
		ordered, paused, empty := &out.Subscriptions[0], &out.Subscriptions[3], &out.Subscriptions[4]
		if len(ordered.ManualOrder) < 2 || len(ordered.Members) == 0 || len(paused.Members) == 0 {
			t.Fatal("missing members or manual order for ownership check")
		}
		ordered.Members[0] = "changed"
		if !slices.Equal(ordered.ManualOrder, []string{"o-primary", "o-a", "o-z"}) {
			t.Errorf("changing engine members changed manual order: %v", ordered.ManualOrder)
		}
		ordered.ManualOrder[1] = "changed"
		if !slices.Equal(cfg.Subscriptions[0].ManualBackups, []string{"o-a", "o-off", "o-z"}) {
			t.Errorf("changing manual order changed input backups: %v", cfg.Subscriptions[0].ManualBackups)
		}
		paused.Members[0] = "changed"
		if !slices.Equal(empty.Members, []string{"block"}) {
			t.Errorf("changing the paused chain changed the empty chain: %v", empty.Members)
		}
		again, err := Compile(Input{Config: cfg})
		if err != nil {
			t.Fatal(err)
		}
		if len(again.Subscriptions) == 0 || !slices.Equal(again.Subscriptions[0].Members, []string{"o-z", "o-primary", "o-a"}) ||
			!slices.Equal(again.Subscriptions[0].ManualOrder, []string{"o-primary", "o-a", "o-z"}) {
			t.Errorf("changing the first results affected recompilation: %+v", again.Subscriptions)
		}
	})
}
