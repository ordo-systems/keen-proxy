package filterlist

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func writeMatchSnapshot(t *testing.T, m *Manager, s model.FilterSource, parsed Parsed) {
	t.Helper()
	raw, err := json.Marshal(snapshot{URL: s.URL, Parsed: parsed})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.path(s), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

// TestManagerMatchSemantics pins matching, exception precedence, and name
// normalization behavior before optimizing Manager.Match.
func TestManagerMatchSemantics(t *testing.T) {
	first := model.FilterSource{ID: "first", URL: "https://filter.invalid/first", Enabled: true}
	second := model.FilterSource{ID: "second", URL: "https://filter.invalid/second", Enabled: true}
	m := New(t.TempDir(), nil)
	writeMatchSnapshot(t, m, first, Parsed{
		Domains: []string{"ads.test", "except.test", "local.test"},
		Allow:   []string{"ok.local.test", "safe.ads.test"},
	})
	writeMatchSnapshot(t, m, second, Parsed{
		Domains: []string{"ads.test", "except.test", "safe.ads.test"},
	})
	m.Configure(model.Filters{
		Sources:    []model.FilterSource{first, second},
		Exceptions: []string{"except.test"},
	})
	for _, tc := range []struct {
		name, query, want string
	}{
		{"source precedence", "ads.test", "first"},
		{"mixed case suffix", "SUB.ADS.Test", "first"},
		{"trailing dot", "sub.ads.test.", "first"},
		{"miss", "www.unlisted.test", ""},
		{"global exception", "except.test", ""},
		{"global exception mixed case suffix", "Sub.EXCEPT.test.", ""},
		{"local exception", "ok.local.test", ""},
		{"local exception falls through", "sub.SAFE.ads.Test", "second"},
		{"repeated trailing dots exact", "ads.test..", ""},
		{"repeated trailing dots subdomain", "sub.ads.test..", "first"},
		{"empty", "", ""},
		{"dot only", ".", ""},
		{"nonASCII label before suffix", "\u00dc.ADS.TEST", "first"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := m.Match(tc.query); got != tc.want {
				t.Fatalf("Match(%q) = %q, want %q", tc.query, got, tc.want)
			}
		})
	}
}
