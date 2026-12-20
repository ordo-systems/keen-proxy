package ruletags

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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
		if tc.got != tc.want {
			t.Errorf("%s = %q, want %q", tc.name, tc.got, tc.want)
		}
	}
	if DNSDigestSize != 8 {
		t.Errorf("DNSDigestSize = %d, want 8", DNSDigestSize)
	}
}

func TestDomainTagFormatAndDeterminism(t *testing.T) {
	g := model.Group{
		Name:    "Streaming",
		Target:  "vpn-1",
		Entries: []string{"example.com", "example.org"},
	}

	got := DomainTag(g)
	if !strings.HasPrefix(got, DNSTagPrefix) {
		t.Fatalf("DomainTag(%+v) = %q, want prefix %q", g, got, DNSTagPrefix)
	}
	digest := strings.TrimPrefix(got, DNSTagPrefix)
	if len(digest) != 2*DNSDigestSize {
		t.Fatalf("DomainTag digest length = %d, want %d", len(digest), 2*DNSDigestSize)
	}
	for _, r := range digest {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			t.Fatalf("DomainTag(%+v) = %q contains non-lowercase-hex char %q", g, got, r)
		}
	}

	raw, err := json.Marshal(g)
	if err != nil {
		t.Fatalf("json.Marshal(group): %v", err)
	}
	sum := sha256.Sum256(raw)
	want := "dns-" + hex.EncodeToString(sum[:8])
	if got != want {
		t.Fatalf("DomainTag(%+v) = %q, want %q", g, got, want)
	}
	if second := DomainTag(g); second != got {
		t.Fatalf("DomainTag not deterministic: first %q, second %q", got, second)
	}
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
	if got := DomainTag(withEmptyNative); got != baseTag {
		t.Errorf("empty NativeRuleSets changed DomainTag: got %q, want %q", got, baseTag)
	}

	withNative := base
	withNative.NativeRuleSets = []string{"feed-a", "feed-b"}
	if got := DomainTag(withNative); got != baseTag {
		t.Errorf("NativeRuleSets changed DomainTag: got %q, want %q", got, baseTag)
	}

	changedName := base
	changedName.Name = "Other"
	if got := DomainTag(changedName); got == baseTag {
		t.Errorf("Name change did not change DomainTag: still %q", got)
	}

	changedEntries := base
	changedEntries.Entries = []string{"other.example"}
	if got := DomainTag(changedEntries); got == baseTag {
		t.Errorf("Entries change did not change DomainTag: still %q", got)
	}

	changedTarget := base
	changedTarget.Target = "vpn-2"
	if got := DomainTag(changedTarget); got == baseTag {
		t.Errorf("Target change did not change DomainTag: still %q", got)
	}

	changedProfiles := base
	changedProfiles.NDMSProfiles = []string{"region"}
	if got := DomainTag(changedProfiles); got == baseTag {
		t.Errorf("NDMSProfiles change did not change DomainTag: still %q", got)
	}
}
