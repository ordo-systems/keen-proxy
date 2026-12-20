package ruletags

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTagConstants(t *testing.T) {
	checks := []struct {
		name string
		got  string
		want string
	}{
		{"CountryTagPrefix", CountryTagPrefix, "geoip-"},
		{"CategoryTagPrefix", CategoryTagPrefix, "geocat-"},
		{"NativeRuleSetTagPrefix", NativeRuleSetTagPrefix, "native-srs-"},
		{"DNSTagPrefix", DNSTagPrefix, "dns-"},
		{"GroupTagPrefix", GroupTagPrefix, "group-"},
		{"ClientOffTag", ClientOffTag, "clients-off"},
		{"ClientSplitTag", ClientSplitTag, "clients-split"},
		{"ClientFullTagPrefix", ClientFullTagPrefix, "clients-full-"},
		{"ClientProfileTagPrefix", ClientProfileTagPrefix, "clients-profile-"},
	}
	for _, tc := range checks {
		assert.Equal(t, tc.want, tc.got, "%s", tc.name)
	}
	assert.Equal(t, 8, DNSDigestSize)
}

func TestDomainTagFormatAndDeterminism(t *testing.T) {
	g := model.Group{
		Name:    "Streaming",
		Target:  "vpn-1",
		Entries: []string{"example.com", "example.org"},
	}

	got := DomainTag(g)
	require.True(t, strings.HasPrefix(got, DNSTagPrefix), "DomainTag(%+v) = %q, want prefix %q", g, got, DNSTagPrefix)
	digest := strings.TrimPrefix(got, DNSTagPrefix)
	require.Len(t, digest, 2*DNSDigestSize)
	for _, r := range digest {
		require.True(t, r >= '0' && r <= '9' || r >= 'a' && r <= 'f', "DomainTag(%+v) = %q contains non-lowercase-hex char %q", g, got, r)
	}

	raw, err := json.Marshal(g)
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	want := "dns-" + hex.EncodeToString(sum[:8])
	require.Equal(t, want, got)
	require.Equal(t, got, DomainTag(g), "DomainTag not deterministic")
}

func TestDomainTagIgnoresNativeRuleSetsAndTracksFallbackFields(t *testing.T) {
	base := model.Group{
		Name:    "Media",
		Target:  "vpn-1",
		Entries: []string{"media.example"},
	}
	baseTag := DomainTag(base)

	withEmptyNative := base
	withEmptyNative.NativeRuleSets = []string{}
	assert.Equal(t, baseTag, DomainTag(withEmptyNative), "empty NativeRuleSets changed DomainTag")

	withNative := base
	withNative.NativeRuleSets = []string{"feed-a", "feed-b"}
	assert.Equal(t, baseTag, DomainTag(withNative), "NativeRuleSets changed DomainTag")

	changedName := base
	changedName.Name = "Other"
	assert.NotEqual(t, baseTag, DomainTag(changedName), "Name change did not change DomainTag")

	changedEntries := base
	changedEntries.Entries = []string{"other.example"}
	assert.NotEqual(t, baseTag, DomainTag(changedEntries), "Entries change did not change DomainTag")

	changedTarget := base
	changedTarget.Target = "vpn-2"
	assert.NotEqual(t, baseTag, DomainTag(changedTarget), "Target change did not change DomainTag")

	changedProfiles := base
	changedProfiles.NDMSProfiles = []string{"region"}
	assert.NotEqual(t, baseTag, DomainTag(changedProfiles), "NDMSProfiles change did not change DomainTag")
}
