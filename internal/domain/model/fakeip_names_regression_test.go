package model

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestFakeIPNamesRegression(t *testing.T) {
	oversizedName := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 63)
	oversizedLabel := strings.Repeat("a", 64) + ".example"
	cfg := Config{Groups: []Group{
		{Name: "Manual", FakeIP: true, Target: TargetDirect,
			Entries: []string{
				" Zeta.EXAMPLE. # * comment", "Beta.example", "b\u00fccher.example", "beta.example",
				" Disabled.EXAMPLE. ", "*.disabled-wildcard.example", "shared.example",
				"192.0.2.1", "198.51.100.0/24", "# empty",
				" *.wild.example # comment", ".suffix.example", oversizedName, oversizedLabel,
			},
			DisabledEntries: []string{"disabled.example", "disabled-wildcard.example", "shared.example"}},
		{Name: "Other", FakeIP: true, Target: "tunnel", Entries: []string{"alpha.example", "ZETA.example", "shared.example"}},
		{Name: "Disabled", FakeIP: true, Disabled: true, Target: TargetBlock, Entries: []string{"disabled-group.example"}},
		{Name: "No opt-in", Entries: []string{"not-opted-in.example"}},
		{Name: "Blocked", FakeIP: true, Target: TargetBlock, Entries: []string{"blocked.example", "*.blocked.example"}},
		{Name: "Preset", FakeIP: true, Preset: &Preset{ID: "test"}, Entries: []string{"preset.example"}},
		{Name: "Rule set", FakeIP: true, NativeRuleSets: []string{"synthetic"}, Entries: []string{"native.example"}},
		{Name: "UDP", FakeIP: true, UDPPorts: []string{"443"}, Entries: []string{"udp.example"}},
		{Name: "Countries", FakeIP: true, Countries: []string{"FI"}, Entries: []string{"country.example"}},
		{Name: "Categories", FakeIP: true, Categories: []string{"test"}, Entries: []string{"category.example"}},
	}}

	before, err := cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"alpha.example", "beta.example", "shared.example", "xn--bcher-kva.example", "zeta.example"}
	if got := cfg.FakeIPNames(); !slices.Equal(got, want) {
		t.Errorf("FakeIPNames = %q, want %q", got, want)
	} else {
		got[0] = "changed.example"
	}

	var diagnostics []string
	got := cfg.fakeIPNames(func(format string, args ...any) {
		diagnostics = append(diagnostics, fmt.Sprintf(format, args...))
	})
	if !slices.Equal(got, want) {
		t.Errorf("FakeIP names with diagnostics = %q, want %q", got, want)
	}
	wantDiagnostics := []string{
		`groups[0] "Manual" fake_ip: " *.wild.example # comment" must be a plain domain name (no wildcard or leading dot)`,
		`groups[0] "Manual" fake_ip: ".suffix.example" must be a plain domain name (no wildcard or leading dot)`,
		fmt.Sprintf(`groups[0] "Manual" fake_ip: %q must be a plain domain name (no wildcard or leading dot)`, oversizedName),
		fmt.Sprintf(`groups[0] "Manual" fake_ip: %q must be a plain domain name (no wildcard or leading dot)`, oversizedLabel),
		`groups[4] "Blocked" fake_ip: only ordinary manual groups support FakeIP`,
		`groups[5] "Preset" fake_ip: only ordinary manual groups support FakeIP`,
		`groups[6] "Rule set" fake_ip: only ordinary manual groups support FakeIP`,
		`groups[7] "UDP" fake_ip: only ordinary manual groups support FakeIP`,
		`groups[8] "Countries" fake_ip: only ordinary manual groups support FakeIP`,
		`groups[9] "Categories" fake_ip: only ordinary manual groups support FakeIP`,
	}
	if !slices.Equal(diagnostics, wantDiagnostics) {
		t.Errorf("FakeIP diagnostics = %q, want %q", diagnostics, wantDiagnostics)
	}

	after, err := cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, before) {
		t.Error("collecting or changing the returned names modified the configuration")
	}
	if got := (&Config{}).FakeIPNames(); got != nil {
		t.Errorf("empty configuration returned %q, want nil", got)
	}
}
