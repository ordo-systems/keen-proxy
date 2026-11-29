package daemon

import (
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/devices"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestDevicesMarksMultiLANAddressConflicts(t *testing.T) {
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.10 0x1 0x2 02:00:00:00:00:02 * br1
192.0.2.20 0x1 0x2 02:00:00:00:00:03 * br0
192.0.2.20 0x1 0x2 02:00:00:00:00:03 * br1
`
	d := newMemoryDaemon(t, "", nil)
	cfg := &model.Config{LAN: model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1"}}}
	cfg.Defaults()
	d.cfg = cfg
	d.neighbors = devices.ParseARP(strings.NewReader(arp), cfg.LAN.IngressInterfaces(), true)

	got := d.Devices()
	flags := map[string]bool{}
	for _, device := range got {
		flags[device.MAC] = device.AddressConflict
	}
	if !flags["02:00:00:00:00:01"] || !flags["02:00:00:00:00:02"] {
		t.Fatalf("colliding MACs are not marked: %+v", got)
	}
	if flags["02:00:00:00:00:03"] {
		t.Fatalf("one MAC on two ingress interfaces is not a conflict: %+v", got)
	}

	// The same snapshot in single-LAN mode must not report a conflict.
	single := cfg.Clone()
	single.LAN.AdditionalInterfaces = nil
	d.cfg = single
	for _, device := range d.Devices() {
		if device.AddressConflict {
			t.Fatalf("single-LAN device reported a conflict: %+v", device)
		}
	}
}
