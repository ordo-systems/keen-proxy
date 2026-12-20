package daemon

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/stretchr/testify/require"
)

func TestDevicesMarksMultiLANBindingAmbiguity(t *testing.T) {
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.10 0x1 0x2 02:00:00:00:00:02 * br1
192.0.2.20 0x1 0x2 02:00:00:00:00:03 * br0
192.0.2.20 0x1 0x2 02:00:00:00:00:03 * br1
192.0.2.30 0x1 0x2 02:00:00:00:00:04 * br0
198.51.100.30 0x1 0x2 02:00:00:00:00:04 * br1
`
	d := newMemoryDaemon(t, "", nil)
	cfg := &model.Config{
		LAN:     model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1"}},
		Clients: []model.Client{{Name: "Roaming laptop", MAC: "02:00:00:00:00:04", Mode: model.ModeFull, Target: "direct"}},
	}
	cfg.Defaults()
	d.cfg = cfg
	d.neighbors = devices.ParseARP(strings.NewReader(arp), cfg.LAN.IngressInterfaces(), true)

	got := map[string]Device{}
	for _, device := range d.Devices() {
		got[device.MAC] = device
	}
	require.Equal(t, 4, d.Status(t.Context()).OnlineDevices, "online device count")
	require.True(t, got["02:00:00:00:00:01"].AddressConflict, "colliding MACs are not marked: %+v", got)
	require.True(t, got["02:00:00:00:00:02"].AddressConflict, "colliding MACs are not marked: %+v", got)
	require.False(t, got["02:00:00:00:00:03"].AddressConflict, "one MAC on two ingress interfaces is not ambiguous: %+v", got["02:00:00:00:00:03"])
	require.False(t, got["02:00:00:00:00:03"].BindingUnresolved, "one MAC on two ingress interfaces is not ambiguous: %+v", got["02:00:00:00:00:03"])
	roaming, ok := got["02:00:00:00:00:04"]
	require.True(t, ok, "MAC with several learned IPv4 addresses is missing: %+v", got)
	require.True(t, roaming.BindingUnresolved, "several bindings must stay unresolved without a chosen address: %+v", roaming)
	require.False(t, roaming.AddressConflict, "several bindings must stay unresolved without a chosen address: %+v", roaming)
	require.Empty(t, roaming.IP, "several bindings must stay unresolved without a chosen address: %+v", roaming)
	require.Equal(t, "Roaming laptop", roaming.Client, "configured identity lost on unresolved MAC: %+v", roaming)
	require.Equal(t, model.ModeFull, roaming.Mode, "configured identity lost on unresolved MAC: %+v", roaming)
	raw, err := json.Marshal(roaming)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"binding_unresolved":true`, "API device does not expose an unresolved binding without an address: %s", raw)
	require.Contains(t, string(raw), `"ip":""`, "API device does not expose an unresolved binding without an address: %s", raw)

	// The same snapshot in single-LAN mode must not report a conflict or an
	// unresolved MAC binding.
	single := cfg.Clone()
	single.LAN.AdditionalInterfaces = nil
	d.cfg = single
	require.Equal(t, 3, d.Status(t.Context()).OnlineDevices, "single-LAN online device count")
	singleDevices := map[string]Device{}
	for _, device := range d.Devices() {
		require.False(t, device.AddressConflict, "single-LAN device reported an ambiguous binding: %+v", device)
		require.False(t, device.BindingUnresolved, "single-LAN device reported an ambiguous binding: %+v", device)
		singleDevices[device.MAC] = device
	}
	require.NotContains(t, singleDevices, "02:00:00:00:00:04", "multiple bindings leaked into single-LAN devices: %+v", singleDevices)
}
