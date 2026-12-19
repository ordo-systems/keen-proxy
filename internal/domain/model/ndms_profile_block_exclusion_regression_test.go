package model_test

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestMatchesNDMSProfileExcludesExplicitlyAssignedBlocks(t *testing.T) {
	for _, tt := range []struct {
		name    string
		profile model.NDMSProfile
	}{
		{"assigned", model.NDMSProfile{ID: "scoped"}},
		{"all_groups", model.NDMSProfile{ID: "unassigned", AllGroups: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			group := model.Group{Target: model.TargetDirect, NDMSProfiles: []string{"scoped"}}
			if !group.MatchesNDMSProfile(tt.profile) {
				t.Fatal("the non-block group should match this profile")
			}
			group.Target = model.TargetBlock
			if group.MatchesNDMSProfile(tt.profile) {
				t.Fatal("the global block must stay outside the profile's group selection")
			}
		})
	}
}
