package daemon

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestScopedDNSDomainSelection(t *testing.T) {
	domains := scopedDomains(&model.Group{
		Entries:         []string{"work.example", "retired.example", "10.77.0.80/32"},
		DisabledEntries: []string{"retired.example"},
	})
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"WORK.example.", true},
		{"vpn.work.example.", true},
		{`vpn\.work.example.`, false},
		{"notwork.example.", false},
		{"retired.example.", false},
		{"10.77.0.80.", false},
	} {
		if got := matchesScopedDomain(domains, tc.name); got != tc.want {
			t.Errorf("match %q = %t, want %t", tc.name, got, tc.want)
		}
	}
}
