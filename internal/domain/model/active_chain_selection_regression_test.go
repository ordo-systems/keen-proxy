package model

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
			require.Equal(t, tt.want, got, "effective chain")
			other := cfg.ActiveChain(tt.target)
			got[0] = "changed-output"
			assert.Equal(t, tt.want, other, "changing one result changed another live result")
			assert.Equal(t, tt.want, cfg.ActiveChain(tt.target), "changing the result changed a subsequent chain")
			assert.Equal(t, tt.connections, cfg.Connections, "active-chain selection changed the input configuration")
			assert.Equal(t, tt.feeds, cfg.Subscriptions, "active-chain selection changed the input configuration")
		})
	}
}
