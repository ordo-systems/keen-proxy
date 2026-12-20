package topology

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestScopedDirectCarrierRequiresItsOwnTarget(t *testing.T) {
	for _, tt := range []struct {
		name        string
		scope       *model.OpenWrtScope
		scopeTarget string
		want        string
	}{
		{"configured scope", &model.OpenWrtScope{Group: "scope"}, "scope-direct", "scope-port"},
		{"missing target", &model.OpenWrtScope{Group: "scope"}, "absent", ""},
		{"missing scope group", &model.OpenWrtScope{Group: "absent"}, "scope-direct", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &model.Config{
				OpenWrtScope: tt.scope,
				Groups: []model.Group{
					{Name: "other", Target: "other-direct"},
					{Name: "scope", Target: tt.scopeTarget},
				},
				Connections: []model.Connection{
					{ID: "other-direct", Type: model.ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "other-port"}},
					{ID: "scope-direct", Type: model.ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "scope-port"}},
				},
			}
			if got := scopedDirectCarrier(cfg); got != tt.want {
				t.Fatalf("scoped direct carrier = %q, want %q", got, tt.want)
			}
		})
	}
}
