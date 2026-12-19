package daemon

import (
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestJournalLANConsentRegression(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, tt := range []struct {
		name   string
		before *model.Config
		after  model.LAN
		want   string
	}{
		{
			name: "additional_wan_reorder_only",
			before: &model.Config{LAN: model.LAN{
				WAN: "synthetic-wan", StrictIngress: true, AdditionalWANs: []string{"synthetic-a", "synthetic-b"},
			}},
			after: model.LAN{
				WAN: "synthetic-wan", StrictIngress: true, AdditionalWANs: []string{"synthetic-b", "synthetic-a"},
			},
			want: "additional WAN exclusions changed",
		},
		{
			name: "grant_and_rotation_do_not_count_unchanged_confirmation",
			before: &model.Config{LAN: model.LAN{ConfirmedLANs: map[string]string{
				"synthetic-rotated": a, "synthetic-kept": b, "synthetic-also-kept": a,
			}}},
			after: model.LAN{ConfirmedLANs: map[string]string{
				"synthetic-rotated": b, "synthetic-kept": b, "synthetic-also-kept": a, "synthetic-granted": a,
			}},
			want: "LAN confirmations: 1 granted, 1 changed, 0 revoked",
		},
		{
			name: "same_digest_new_interface",
			before: &model.Config{LAN: model.LAN{ConfirmedLANs: map[string]string{
				"synthetic-old-interface": a,
			}}},
			after: model.LAN{ConfirmedLANs: map[string]string{"synthetic-new-interface": a}},
			want:  "LAN confirmations: 1 granted, 0 changed, 1 revoked",
		},
		{
			name: "ordered_reset_to_empty",
			before: &model.Config{LAN: model.LAN{
				WAN: "synthetic-wan", AdditionalWANs: []string{"synthetic-backup"}, StrictIngress: true,
				ConfirmedLANs: map[string]string{"synthetic-one": a, "synthetic-two": b},
			}},
			want: "primary WAN exclusion changed; additional WAN exclusions changed; strict ingress disabled; " +
				"LAN confirmations: 0 granted, 0 changed, 2 revoked",
		},
		{
			name: "first_start_with_consent",
			after: model.LAN{
				WAN: "synthetic-wan", StrictIngress: true,
				ConfirmedLANs: map[string]string{"synthetic-one": a, "synthetic-two": a},
			},
			want: "first start; primary WAN exclusion changed; strict ingress enabled; " +
				"LAN confirmations: 2 granted, 0 changed, 0 revoked",
		},
		{
			name: "identical_values_and_nil_empty_equivalence",
			before: &model.Config{LAN: model.LAN{
				WAN: "synthetic-wan", AdditionalWANs: []string{"synthetic-backup"}, StrictIngress: true,
			}},
			after: model.LAN{
				WAN: "synthetic-wan", AdditionalWANs: []string{"synthetic-backup"}, StrictIngress: true,
				ConfirmedLANs: map[string]string{},
			},
			want: "no changes",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Exact equality pins the order and excludes interface names and fingerprints.
			if got := configChanges(tt.before, &model.Config{LAN: tt.after}); got != tt.want {
				t.Errorf("audit summary = %q, want %q", got, tt.want)
			}
		})
	}
}
