package model_test

import (
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestNDMSRoutingProfilesKeepsLegacyWithEmptyMapping(t *testing.T) {
	cfg := model.Config{
		NDMSPolicy:   "legacy-scope",
		NDMSProfiles: []model.NDMSProfile{},
	}
	want := []model.NDMSProfile{{ID: "legacy-scope", AllGroups: true}}
	got := slices.Collect(cfg.NDMSRoutingProfiles())
	require.Equal(t, want, got, "routing profiles should keep the legacy all-groups profile")
}
