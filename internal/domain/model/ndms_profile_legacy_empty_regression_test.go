package model_test

import (
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestNDMSRoutingProfilesKeepsLegacyWithEmptyMapping(t *testing.T) {
	cfg := model.Config{
		NDMSPolicy:   "legacy-scope",
		NDMSProfiles: []model.NDMSProfile{},
	}
	want := []model.NDMSProfile{{ID: "legacy-scope", AllGroups: true}}
	got := slices.Collect(cfg.NDMSRoutingProfiles())
	if !slices.Equal(got, want) {
		t.Fatalf("routing profiles = %+v, want the legacy all-groups profile %+v", got, want)
	}
}
