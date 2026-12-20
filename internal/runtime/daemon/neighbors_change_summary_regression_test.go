package daemon

import (
	"maps"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
)

func TestNeighborsChangeSummaryRegression(t *testing.T) {
	binding := func(ip, iface string) devices.ARPBinding {
		return devices.ARPBinding{IP: netip.MustParseAddr(ip), Interface: iface}
	}
	for _, tt := range []struct {
		name     string
		old, cur map[string]devices.ARPBinding
		want     string
	}{
		{name: "nil_and_empty_are_unchanged", cur: map[string]devices.ARPBinding{}},
		{
			name: "same_ip_on_another_interface_is_unchanged",
			old:  map[string]devices.ARPBinding{"02:00:00:00:00:01": binding("192.0.2.1", "fixture-a")},
			cur:  map[string]devices.ARPBinding{"02:00:00:00:00:01": binding("192.0.2.1", "fixture-b")},
		},
		{
			name: "added_only",
			cur:  map[string]devices.ARPBinding{"02:00:00:00:00:01": binding("192.0.2.1", "fixture-a")},
			want: "added: 192.0.2.1 (02:00:00:00:00:01); online: 1",
		},
		{
			name: "removed_only",
			old:  map[string]devices.ARPBinding{"02:00:00:00:00:01": binding("192.0.2.1", "fixture-a")},
			want: "removed: 192.0.2.1 (02:00:00:00:00:01); online: 0",
		},
		{
			name: "mixed_changes_in_display_order",
			old: map[string]devices.ARPBinding{
				"02:00:00:00:00:01": binding("192.0.2.77", "fixture-a"),
				"02:00:00:00:00:02": binding("192.0.2.9", "fixture-a"),
				"02:00:00:00:00:03": binding("192.0.2.10", "fixture-a"),
				"02:00:00:00:00:04": binding("192.0.2.4", "fixture-a"),
			},
			cur: map[string]devices.ARPBinding{
				"02:00:00:00:00:01": binding("192.0.2.100", "fixture-a"),
				"02:00:00:00:00:04": binding("192.0.2.4", "fixture-a"),
				"02:00:00:00:00:05": binding("192.0.2.9", "fixture-a"),
			},
			want: "added: 192.0.2.100 (02:00:00:00:00:01), 192.0.2.9 (02:00:00:00:00:05); " +
				"removed: 192.0.2.10 (02:00:00:00:00:03), 192.0.2.9 (02:00:00:00:00:02); online: 3",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			old, cur := maps.Clone(tt.old), maps.Clone(tt.cur)
			assert.Equal(t, tt.want, neighborsChange(tt.old, tt.cur), "neighborsChange")
			assert.Equal(t, old, tt.old, "neighborsChange changed old input map")
			assert.Equal(t, cur, tt.cur, "neighborsChange changed cur input map")
		})
	}
}
