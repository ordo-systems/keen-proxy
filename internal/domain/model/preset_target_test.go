package model

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPresetPinRequiresFeedAndPreset(t *testing.T) {
	c := subscriptionConfig()
	c.Groups = []Group{{Name: "Video", Target: "feed", SubscriptionMember: "feed-aaa", Entries: []string{"example.org"}}}
	require.ErrorContains(t, c.Validate(), "subscription_member", "ordinary group accepted a pin")
	c.Groups[0].Preset = &Preset{ID: "video", Version: "v1"}
	c.Groups[0].Target = TargetDirect
	require.ErrorContains(t, c.Validate(), "subscription_member", "direct target accepted a pin")
}
