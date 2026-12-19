package members

import (
	"reflect"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestSubscriptionUserAgentChangePreservesDraftMembersAndSelection(t *testing.T) {
	const url = "https://provider.example/sub"
	prev := &model.Config{
		Subscriptions: []model.Subscription{{
			ID: "feed", URL: url, Mode: model.SubscriptionManual, Selected: "primary",
			ManualBackups: []string{"backup"}, RefreshInterval: 600,
		}},
		Connections: []model.Connection{
			{ID: "primary", Subscription: "feed", Disabled: true},
			{ID: "backup", Subscription: "feed"},
			{ID: "standalone", Link: "trojan://pw@standalone.example:443#S"},
		},
	}
	next := prev.Clone()
	next.Subscriptions[0].UserAgent = "ProviderClient/1.2"
	want := next.Clone()
	PrepareDraft(prev, next)
	if !reflect.DeepEqual(next, want) {
		t.Fatalf("User-Agent-only edit changed the draft:\ngot  %+v\nwant %+v", next, want)
	}

	// A URL change still replaces the source, while the connection list keeps
	// only unrelated entries.
	next.Subscriptions[0].URL = "https://other.example/sub"
	PrepareDraft(prev, next)
	if got := next.SubscriptionMembers("feed"); len(got) != 0 {
		t.Fatalf("URL change retained old members: %v", got)
	}
	if len(next.Connections) != 1 || next.Connections[0].ID != "standalone" {
		t.Fatalf("URL change retained unrelated connections incorrectly: %+v", next.Connections)
	}
	if sub := next.Subscriptions[0]; sub.Selected != "" || !sub.SelectionRequired || sub.ManualBackups != nil || sub.UserAgent != "ProviderClient/1.2" {
		t.Fatalf("URL change prepared subscription = %+v", sub)
	}
}

func TestSubscriptionChangePreparation(t *testing.T) {
	const oldURL, newURL = "https://old.invalid/feed", "https://new.invalid/feed"
	t.Run("no previous configuration", func(t *testing.T) {
		draft := func() *model.Config {
			return &model.Config{
				Subscriptions: []model.Subscription{{ID: "feed", URL: newURL, Mode: model.SubscriptionManual, Selected: "primary", ManualBackups: []string{"backup"}}},
				Connections:   []model.Connection{{ID: "primary", Subscription: "feed"}, {ID: "backup", Subscription: "feed"}},
			}
		}
		next, want := draft(), draft()
		PrepareDraft(nil, next)
		if !reflect.DeepEqual(next, want) {
			t.Errorf("initial settings or members changed: subscriptions=%+v connections=%+v", next.Subscriptions, next.Connections)
		}
	})

	t.Run("manual choice", func(t *testing.T) {
		type choice struct {
			selected string
			required bool
		}
		manual, auto := model.SubscriptionManual, model.SubscriptionAuto
		for _, tc := range []struct {
			name, mode               string
			oldURL, nextURL          string
			old, next, want          choice
			keepBackupsAndConnection bool
		}{
			{"unchanged source keeps lost choice", manual, oldURL, oldURL, choice{"", true}, choice{}, choice{"", true}, true},
			{"explicit pin on unchanged source", manual, oldURL, oldURL, choice{"", true}, choice{"primary", false}, choice{"primary", false}, true},
			{"automatic mode ignores lost choice", auto, oldURL, oldURL, choice{"", true}, choice{}, choice{}, true},
			{"new source has no old choice", manual, "", newURL, choice{}, choice{"primary", false}, choice{"primary", false}, true},
			{"replacement clears submitted pin", manual, oldURL, newURL, choice{}, choice{"primary", false}, choice{"", true}, false},
			{"replacement remembers previous pin", manual, oldURL, newURL, choice{"primary", false}, choice{}, choice{"", true}, false},
			{"replacement remembers lost choice", manual, oldURL, newURL, choice{"", true}, choice{}, choice{"", true}, false},
			{"unselected replacement needs no choice", manual, oldURL, newURL, choice{}, choice{}, choice{}, false},
			{"automatic replacement leaves choice cleanup to validation", auto, oldURL, newURL, choice{"primary", true}, choice{"primary", false}, choice{"primary", false}, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				member := model.Connection{ID: "primary", Subscription: "feed", Disabled: true}
				prior := func() *model.Config {
					prev := &model.Config{}
					if tc.oldURL != "" {
						prev.Subscriptions = []model.Subscription{{
							ID: "feed", URL: tc.oldURL, Mode: manual, Selected: tc.old.selected,
							SelectionRequired: tc.old.required, ManualBackups: []string{"previous-backup"},
						}}
						prev.Connections = []model.Connection{member}
					}
					return prev
				}
				prev, wantPrev := prior(), prior()
				next := &model.Config{
					Subscriptions: []model.Subscription{{
						ID: "feed", URL: tc.nextURL, Mode: tc.mode, Selected: tc.next.selected,
						SelectionRequired: tc.next.required, ManualBackups: []string{"first", "second"},
					}},
					Connections: []model.Connection{member},
				}
				want := model.Subscription{
					ID: "feed", URL: tc.nextURL, Mode: tc.mode, Selected: tc.want.selected,
					SelectionRequired: tc.want.required,
				}
				var wantMemberIDs []string
				if tc.keepBackupsAndConnection {
					want.ManualBackups = []string{"first", "second"}
					wantMemberIDs = []string{"primary"}
				}

				PrepareDraft(prev, next)
				if !reflect.DeepEqual(next.Subscriptions, []model.Subscription{want}) {
					t.Errorf("prepared subscriptions = %+v, want %+v", next.Subscriptions, want)
				}
				if got := next.SubscriptionMembers("feed"); !slices.Equal(got, wantMemberIDs) {
					t.Errorf("prepared members = %v, want %v", got, wantMemberIDs)
				}
				if !reflect.DeepEqual(prev, wantPrev) {
					t.Errorf("previous settings or members changed: subscriptions=%+v connections=%+v", prev.Subscriptions, prev.Connections)
				}
			})
		}
	})

	t.Run("members belong to their source", func(t *testing.T) {
		prev := &model.Config{Subscriptions: []model.Subscription{
			{ID: "right", URL: oldURL}, {ID: "stable", URL: oldURL}, {ID: "left", URL: oldURL},
		}}
		standalone := model.Connection{ID: "standalone"}
		stable := model.Connection{ID: "stable-member", Subscription: "stable", Disabled: true}
		added := model.Connection{ID: "new-member", Subscription: "added"}
		next := &model.Config{
			Subscriptions: []model.Subscription{
				{ID: "left", URL: newURL}, {ID: "added", URL: newURL}, {ID: "right", URL: newURL}, {ID: "stable", URL: oldURL},
			},
			Connections: []model.Connection{
				{ID: "left-first", Subscription: "left"}, stable, {ID: "right-first", Subscription: "right"},
				standalone, {ID: "left-disabled", Subscription: "left", Disabled: true}, added,
			},
		}
		wantOrder := []model.Subscription{
			{ID: "left", URL: newURL}, {ID: "added", URL: newURL}, {ID: "right", URL: newURL}, {ID: "stable", URL: oldURL},
		}
		PrepareDraft(prev, next)
		if want := []model.Connection{stable, standalone, added}; !reflect.DeepEqual(next.Connections, want) {
			t.Errorf("retained connections = %+v, want %+v", next.Connections, want)
		}
		if !reflect.DeepEqual(next.Subscriptions, wantOrder) {
			t.Errorf("subscription order or source changed: got %+v, want %+v", next.Subscriptions, wantOrder)
		}
	})
}
