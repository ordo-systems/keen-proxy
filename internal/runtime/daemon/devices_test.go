package daemon

import (
	"encoding/json"
	"maps"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/stretchr/testify/assert"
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

func TestDevicesInventoryMergesEvidence(t *testing.T) {
	const (
		conflict       = "02:00:00:00:00:01"
		pinned         = "02:00:00:00:00:02"
		unresolvedOff  = "02:00:00:00:00:03"
		unresolved     = "02:00:00:00:00:04"
		multiSameIP    = "02:00:00:00:00:05"
		offlineOff     = "02:00:00:00:00:06"
		offlineSplit   = "02:00:00:00:00:07"
		labelManual    = "02:00:00:00:00:08"
		labelUnpinned  = "02:00:00:00:00:09"
		manual         = "02:00:00:00:00:0a"
		hiddenManual   = "02:00:00:00:00:0b"
		hiddenTarget   = "02:00:00:00:00:0c"
		hiddenUnmapped = "02:00:00:00:00:0d"
		unknownLabel   = "02:00:00:00:00:0e"
		manualMode     = "02:00:00:00:00:0f"
		unpinnedMulti  = "02:00:00:00:00:10"
	)
	ip2 := netip.MustParseAddr("192.0.2.2")
	ip10 := netip.MustParseAddr("192.0.2.10")
	ip20 := netip.MustParseAddr("192.0.2.20")
	now := time.Now()
	fresh, stale := now.Add(time.Hour), now.Add(-time.Hour)
	// Populate only the already-accepted state. A bare daemon has no platform
	// readers or workers; deliberately differing live/polled state is not inventory.
	d := &Daemon{
		cfg: &model.Config{
			LAN:        model.LAN{Interface: "lan", AdditionalInterfaces: []string{"guest"}},
			NDMSPolicy: "selected",
			Clients: []model.Client{
				{MAC: pinned, Name: "Pinned", IP: "192.0.2.11"},
				{MAC: multiSameIP, Name: "Named"},
				{MAC: unresolved, Name: "Unresolved", IP: "192.0.2.41"},
				{MAC: offlineOff, Name: "Excluded", IP: "192.0.2.3"},
				{MAC: offlineSplit, Name: "Selected", IP: "192.0.2.12"},
				{MAC: labelManual, Name: "Manual offline", IP: "192.0.2.14", Mode: model.ModeFull},
				{MAC: labelUnpinned, Name: "Label identity"},
				{MAC: manual, Name: "Earlier identity", Mode: model.ModeOff},
				{MAC: "02-00-00-00-00-0A", Name: "Target override", Target: model.TargetDirect},
				{MAC: hiddenManual, IP: "192.0.2.30", Mode: model.ModeOff},
				{MAC: hiddenTarget, IP: "192.0.2.31", Target: model.TargetDirect},
				{MAC: hiddenUnmapped, IP: "192.0.2.32"},
				{MAC: manualMode, Name: "Mode override", Mode: model.ModeFull},
				{MAC: "invalid", Name: "Rejected identity"},
			},
		},
		deviceRuntime: deviceRuntime{
			neighbors: devices.Neighbors{
				Unique: map[string]devices.ARPBinding{
					conflict: {IP: ip10}, pinned: {IP: ip10}, multiSameIP: {IP: ip20}, manual: {IP: ip2},
					manualMode: {IP: netip.MustParseAddr("192.0.2.15")},
				},
				Multiple: map[string][]devices.ARPBinding{
					multiSameIP:   {{IP: ip20, Interface: "lan"}, {IP: ip20, Interface: "guest"}},
					unresolvedOff: {{IP: netip.MustParseAddr("192.0.2.30")}, {IP: netip.MustParseAddr("198.51.100.30")}},
					unresolved:    {{IP: netip.MustParseAddr("192.0.2.40")}, {IP: netip.MustParseAddr("198.51.100.40")}},
					unpinnedMulti: {{IP: netip.MustParseAddr("192.0.2.50")}, {IP: netip.MustParseAddr("198.51.100.50")}},
				},
			},
			ndms: ndmsState{
				latest: ndmsSnapshot{hosts: map[string]string{manual: "different", hiddenUnmapped: "selected"}},
				accepted: ndmsRouting{
					profiles: map[string]bool{"selected": true},
					members: map[string]string{
						conflict: "selected", pinned: "selected", unresolvedOff: "", unresolved: "selected",
						multiSameIP: "selected", offlineOff: "", offlineSplit: "selected", labelManual: "selected",
						labelUnpinned: "selected", manual: "", hiddenManual: "selected", hiddenTarget: "selected",
						manualMode: "", unpinnedMulti: "selected",
					},
				},
			},
			deviceNames: map[string]cachedDeviceName{
				manual:       {ip: ip2, expires: fresh, name: devices.Name{Hostname: "fresh.lan", Source: "dhcp"}},
				conflict:     {ip: ip20, expires: fresh, name: devices.Name{Hostname: "wrong-address", Source: "ptr"}},
				multiSameIP:  {ip: ip20, expires: stale, name: devices.Name{Hostname: "expired", Source: "ptr"}},
				offlineSplit: {ip: netip.MustParseAddr("192.0.2.12"), expires: fresh, name: devices.Name{Hostname: "cached-only", Source: "dhcp"}},
			},
			labelsUntil: fresh,
			routerLabels: map[string]string{
				manual: "Desk", offlineSplit: "Saved label", labelManual: "Offline label",
				labelUnpinned: "Only a label", unresolvedOff: "Roaming", unknownLabel: "Unknown", "invalid": "Rejected",
				"": "Missing MAC",
			},
		},
	}
	d.live.Store(&model.Config{Clients: []model.Client{{MAC: manual, Name: "Not the applied view used here"}}})

	offline := false
	want := []Device{
		{MAC: manual, IP: "192.0.2.2", Client: "Target override", RoutingSource: "manual", Hostname: "fresh.lan", HostnameSource: "dhcp", RouterLabel: "Desk"},
		{MAC: offlineOff, IP: "192.0.2.3", Client: "Excluded", Mode: model.ModeOff, RoutingSource: "ndms", Online: &offline},
		{MAC: conflict, IP: "192.0.2.10", RoutingSource: "network", AddressConflict: true},
		{MAC: pinned, IP: "192.0.2.10", Client: "Pinned", Mode: model.ModeSplit, RoutingSource: "ndms", AddressConflict: true},
		{MAC: offlineSplit, IP: "192.0.2.12", Client: "Selected", Mode: model.ModeSplit, RoutingSource: "ndms", RouterLabel: "Saved label", Online: &offline},
		{MAC: labelManual, IP: "192.0.2.14", Client: "Manual offline", RouterLabel: "Offline label", Online: &offline},
		{MAC: manualMode, IP: "192.0.2.15", Client: "Mode override", Mode: model.ModeFull, RoutingSource: "manual"},
		{MAC: multiSameIP, IP: "192.0.2.20", Client: "Named", Mode: model.ModeSplit, RoutingSource: "ndms"},
		{MAC: unresolvedOff, Mode: model.ModeOff, RoutingSource: "ndms", BindingUnresolved: true, RouterLabel: "Roaming"},
		{MAC: unresolved, Client: "Unresolved", Mode: model.ModeSplit, RoutingSource: "ndms", BindingUnresolved: true},
		{MAC: labelUnpinned, Client: "Label identity", RouterLabel: "Only a label", Online: &offline},
		{MAC: unpinnedMulti, RoutingSource: "network", BindingUnresolved: true},
	}
	for range 16 {
		assertDeviceInventory(t, d.Devices(), want)
	}
}

func TestDevicesInventorySingleLANAndStaleOverlay(t *testing.T) {
	const (
		first   = "02:00:00:00:00:01"
		second  = "02:00:00:00:00:02"
		multi   = "02:00:00:00:00:03"
		pending = "02:00:00:00:00:04"
	)
	ip := netip.MustParseAddr("198.51.100.2")
	d := &Daemon{
		cfg: &model.Config{
			LAN:        model.LAN{Interface: "lan"},
			NDMSPolicy: "new-policy",
			Clients: []model.Client{
				{MAC: first, Name: "Local identity"},
				{MAC: multi, Name: "Saved identity"},
				{MAC: pending, IP: "198.51.100.4"},
			},
		},
		deviceRuntime: deviceRuntime{
			neighbors: devices.Neighbors{
				Unique:   map[string]devices.ARPBinding{first: {IP: ip}, second: {IP: ip}},
				Multiple: map[string][]devices.ARPBinding{multi: {{IP: ip}, {IP: netip.MustParseAddr("198.51.100.3")}}},
			},
			ndms: ndmsState{accepted: ndmsRouting{
				profiles: map[string]bool{"old-policy": true},
				members:  map[string]string{first: "", pending: "old-policy"},
			}},
			routerLabels: map[string]string{first: "Old label", multi: "Saved label", pending: "Expired offline label"},
			labelsUntil:  time.Now().Add(-time.Hour),
		},
	}
	assertDeviceInventory(t, d.Devices(), []Device{
		{MAC: first, IP: "198.51.100.2", Client: "Local identity", RoutingSource: "network"},
		{MAC: second, IP: "198.51.100.2", RoutingSource: "network"},
	})
	delete(d.routerLabels, pending)
	d.labelsUntil = time.Now().Add(time.Hour)
	offline := false
	assertDeviceInventory(t, d.Devices(), []Device{
		{MAC: first, IP: "198.51.100.2", Client: "Local identity", RoutingSource: "network", RouterLabel: "Old label"},
		{MAC: second, IP: "198.51.100.2", RoutingSource: "network"},
		{MAC: multi, Client: "Saved identity", RouterLabel: "Saved label", Online: &offline},
	})
	d.cfg = nil
	assertDeviceInventory(t, d.Devices(), []Device{
		{MAC: first, IP: "198.51.100.2", RoutingSource: "network", RouterLabel: "Old label"},
		{MAC: second, IP: "198.51.100.2", RoutingSource: "network"},
	})
	d.neighbors.Unique = nil
	require.Nil(t, d.Devices(), "empty inventory")
}

func TestDevicesInventorySnapshotOwnership(t *testing.T) {
	const pinned, label = "02:00:00:00:00:01", "02:00:00:00:00:02"
	d := &Daemon{
		cfg: &model.Config{NDMSPolicy: "selected", Clients: []model.Client{
			{MAC: pinned, Name: "Pinned", IP: "192.0.2.2"},
			{MAC: label, Name: "Label", IP: "192.0.2.3"},
		}},
		deviceRuntime: deviceRuntime{
			ndms: ndmsState{accepted: ndmsRouting{
				profiles: map[string]bool{"selected": true},
				members:  map[string]string{pinned: "selected"},
			}},
			routerLabels: map[string]string{label: "Before"},
			labelsUntil:  time.Now().Add(time.Hour),
		},
	}
	offline := false
	want := []Device{
		{MAC: pinned, IP: "192.0.2.2", Client: "Pinned", Mode: model.ModeSplit, RoutingSource: "ndms", Online: &offline},
		{MAC: label, IP: "192.0.2.3", Client: "Label", RouterLabel: "Before", Online: &offline},
	}
	first, second := d.Devices(), d.Devices()
	assertDeviceInventory(t, first, want)
	assertDeviceInventory(t, second, want)
	*first[0].Online = true
	first[0].Client, first[1].RouterLabel = "caller edit", "caller edit"
	require.False(t, *first[1].Online, "editing one offline row changed another row's online state")
	assertDeviceInventory(t, second, want)
	assertDeviceInventory(t, d.Devices(), want)

	d.mu.Lock()
	started, finished := make(chan struct{}), make(chan []Device, 1)
	go func() {
		close(started)
		finished <- d.Devices()
	}()
	<-started
	select {
	case got := <-finished:
		d.mu.Unlock()
		require.FailNowf(t, "inventory returned an unpublished view while the writer held the lock", "%+v", got)
	case <-time.After(20 * time.Millisecond):
	}
	d.cfg.Clients[0].Name = "Revised"
	d.neighbors.Unique = map[string]devices.ARPBinding{pinned: {IP: netip.MustParseAddr("192.0.2.4")}}
	d.ndms.accepted.members[pinned] = ""
	d.routerLabels[pinned] = "Now observed"
	d.routerLabels[label] = "After"
	d.mu.Unlock()

	select {
	case got := <-finished:
		assertDeviceInventory(t, got, []Device{
			{MAC: label, IP: "192.0.2.3", Client: "Label", RouterLabel: "After", Online: &offline},
			{MAC: pinned, IP: "192.0.2.4", Client: "Revised", Mode: model.ModeOff, RoutingSource: "ndms", RouterLabel: "Now observed"},
		})
	case <-time.After(time.Second):
		require.FailNow(t, "inventory did not return after the writer published and unlocked")
	}
	assertDeviceInventory(t, second, want)
}

func assertDeviceInventory(t *testing.T, got, want []Device) {
	t.Helper()
	require.Len(t, got, len(want), "inventory rows: %+v", got)
	for i := range want {
		assert.Equal(t, want[i], got[i], "inventory row %d", i)
	}
}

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
