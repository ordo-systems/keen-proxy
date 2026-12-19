package model_test

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestGroupTargetResolvesOnlyUsableOwnedPin(t *testing.T) {
	tests := []struct {
		name, target, pin string
		member            model.Connection
		want              string
	}{
		{"unpinned_feed", "feed", "", model.Connection{ID: "member", Subscription: "feed"}, "feed"},
		{"unpinned_direct", "direct", "", model.Connection{ID: "member", Subscription: "feed"}, "direct"},
		{"owned_member", "feed", "member", model.Connection{ID: "member", Subscription: "feed"}, "member"},
		{"missing_feed", "removed", "member", model.Connection{ID: "member", Subscription: "removed"}, "block"},
		{"disabled_feed", "paused", "member", model.Connection{ID: "member", Subscription: "paused"}, "block"},
		{"missing_member", "feed", "member", model.Connection{ID: "replacement", Subscription: "feed"}, "block"},
		{"foreign_member", "feed", "member", model.Connection{ID: "member", Subscription: "foreign"}, "block"},
		{"standalone_member", "feed", "member", model.Connection{ID: "member"}, "block"},
		{"disabled_member", "feed", "member", model.Connection{ID: "member", Subscription: "feed", Disabled: true}, "block"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := model.Config{
				Subscriptions: []model.Subscription{{ID: "feed"}, {ID: "foreign"}, {ID: "paused", Disabled: true}},
				Connections:   []model.Connection{{ID: "other-member", Subscription: "feed"}, tt.member},
				Groups: []model.Group{{
					Name: "Video", Target: tt.target, SubscriptionMember: tt.pin,
					Preset: &model.Preset{ID: "video", Version: "v1"},
				}},
			}
			if got := cfg.GroupTarget(&cfg.Groups[0]); got != tt.want {
				t.Fatalf("GroupTarget() = %q, want %q", got, tt.want)
			}
		})
	}
}
