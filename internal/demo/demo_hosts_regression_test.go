package demo

import (
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestDemoHostsSyntheticOrder(t *testing.T) {
	d := &Demo{cfg: &model.Config{
		Connections: []model.Connection{
			{ID: "primary", Fallback: "backup"},
			{ID: "unrelated-off", Disabled: true},
			{ID: "backup"},
			{ID: "unused"},
		},
		Groups: []model.Group{
			{Target: "primary", Entries: []string{"*.z.example", "inactive.example", "a.example"}, DisabledEntries: []string{"inactive.example"}},
			{Target: "primary", Entries: []string{"disabled-group.example"}, Disabled: true},
			{Target: "backup", Entries: []string{"second.example"}},
			{Target: "direct", Entries: []string{"direct.example"}},
		},
	}}
	for _, tt := range []struct {
		name, tag string
		want      []string
	}{
		{"resolved_groups_in_entry_order", "backup", []string{"z.example", "www.z.example", "a.example", "www.a.example", "second.example", "www.second.example"}},
		{"direct_defaults_after_groups", "direct", []string{"direct.example", "www.direct.example", "ya.ru", "mail.ru", "vk.com", "gosuslugi.ru", "ozon.ru", "wb.ru", "avito.ru"}},
		{"enabled_exit_without_groups", "unused", []string{"api.example.com", "cdn.example.net"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d.mu.Lock()
			got := d.demoHosts(tt.tag)
			d.mu.Unlock()
			if !slices.Equal(got, tt.want) {
				t.Errorf("hosts for %s = %v, want %v", tt.tag, got, tt.want)
			}
		})
	}
}
