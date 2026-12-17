package model

import (
	"reflect"
	"slices"
	"testing"
)

func TestActiveChainSelectionRegression(t *testing.T) {
	tests := []struct {
		name        string
		target      string
		connections []Connection
		feeds       []Subscription
		want        []string
	}{
		{
			name:   "fallback_order_skips_inactive_members",
			target: "primary",
			connections: []Connection{
				{ID: "last", Subscription: "on", Fallback: TargetDirect},
				{ID: "feed-member", Subscription: "off", Fallback: "last"},
				{ID: "primary", Fallback: "disabled"},
				{ID: "disabled", Disabled: true, Fallback: "feed-member"},
			},
			feeds: []Subscription{{ID: "off", Disabled: true}, {ID: "on"}},
			want:  []string{"primary", "last", TargetDirect},
		},
		{
			name:   "duplicate_uses_first_fallback_but_any_active_profile",
			target: "duplicate",
			connections: []Connection{
				{ID: "duplicate", Subscription: "off", Fallback: "backup"},
				{ID: "duplicate", Disabled: true, Fallback: TargetDirect},
				{ID: "duplicate", Subscription: "missing-feed", Fallback: TargetDirect},
				{ID: "duplicate", Fallback: TargetDirect},
				{ID: "backup"},
			},
			feeds: []Subscription{{ID: "off", Disabled: true}},
			want:  []string{"duplicate", "backup"},
		},
		{
			name:   "disabled_chain_can_explicitly_fall_back_to_direct",
			target: "disabled",
			connections: []Connection{
				{ID: "disabled", Disabled: true, Fallback: TargetDirect},
				{ID: TargetDirect, Disabled: true},
			},
			want: []string{TargetDirect},
		},
		{
			name:   "no_usable_member_blocks",
			target: "off",
			connections: []Connection{
				{ID: "off", Subscription: "off", Fallback: "disabled"},
				{ID: "disabled", Disabled: true, Fallback: "missing"},
				{ID: "unrelated"},
			},
			feeds: []Subscription{{ID: "off", Disabled: true}},
			want:  []string{TargetBlock},
		},
		{
			name:   "missing_target_with_nil_connections_blocks",
			target: "missing",
			want:   []string{TargetBlock},
		},
		{
			name:        "empty_target_with_empty_connections_blocks",
			connections: []Connection{},
			want:        []string{TargetBlock},
		},
		{
			name:   "cycle_does_not_repeat_members",
			target: "first",
			connections: []Connection{
				{ID: "second", Fallback: "first"},
				{ID: "first", Fallback: "second"},
			},
			want: []string{"first", "second"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{Connections: slices.Clone(tt.connections), Subscriptions: slices.Clone(tt.feeds)}
			got := cfg.ActiveChain(tt.target)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("effective chain = %#v, want %#v", got, tt.want)
			}
			other := cfg.ActiveChain(tt.target)
			got[0] = "changed-output"
			if !reflect.DeepEqual(other, tt.want) {
				t.Errorf("changing one result changed another live result: %#v, want %#v", other, tt.want)
			}
			if fresh := cfg.ActiveChain(tt.target); !reflect.DeepEqual(fresh, tt.want) {
				t.Errorf("changing the result changed a subsequent chain: %#v, want %#v", fresh, tt.want)
			}
			if !reflect.DeepEqual(cfg.Connections, tt.connections) || !reflect.DeepEqual(cfg.Subscriptions, tt.feeds) {
				t.Error("active-chain selection changed the input configuration")
			}
		})
	}
}
