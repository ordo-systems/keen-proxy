package compile_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
)

func TestPrunableClientRuleSetProfileOrdinals(t *testing.T) {
	for _, tt := range []struct {
		label, name string
		want        bool
	}{
		{"zero", "clients-profile-0.json", true},
		{"signed_positive", "clients-profile-+2.json", false},
		{"negative", "clients-profile--1.json", false},
		{"non_decimal", "clients-profile-other.json", false},
		{"legacy_namespace", "clients-full-EU.west-2.json", false},
	} {
		t.Run(tt.label, func(t *testing.T) {
			assert.Equal(t, tt.want, compile.IsPrunableClientRuleSetFilename(tt.name))
		})
	}
}

func TestLegacyFullClientRuleSetDirectChild(t *testing.T) {
	for _, tt := range []struct {
		label, name, wantID string
		wantOK              bool
	}{
		{"opaque_id", "clients-full-EU.west-2.json", "EU.west-2", true},
		{"empty_id", "clients-full-.json", "", false},
		{"wrong_suffix", "clients-full-EU.west-2.txt", "", false},
		{"profile_namespace", "clients-profile-2.json", "", false},
		{"nested_name", "clients-full-site/exit.json", "", false},
		{"backslash_in_name", `clients-full-site\exit.json`, "", false},
	} {
		t.Run(tt.label, func(t *testing.T) {
			id, ok := compile.LegacyFullClientRuleSetID(tt.name)
			require.Equal(t, tt.wantOK, ok)
			if ok {
				assert.Equal(t, tt.wantID, id)
			}
		})
	}
}
