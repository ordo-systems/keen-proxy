package model

import (
	"strings"
	"testing"
)

func TestPresetPinRequiresFeedAndPreset(t *testing.T) {
	c := subscriptionConfig()
	c.Groups = []Group{{Name: "Video", Target: "feed", SubscriptionMember: "feed-aaa", Entries: []string{"example.org"}}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "subscription_member") {
		t.Fatalf("ordinary group accepted a pin: %v", err)
	}
	c.Groups[0].Preset = &Preset{ID: "video", Version: "v1"}
	c.Groups[0].Target = TargetDirect
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "subscription_member") {
		t.Fatalf("direct target accepted a pin: %v", err)
	}
}
