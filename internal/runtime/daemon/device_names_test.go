package daemon

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDiscoveredNameDoesNotOverwriteClientOrBlockAPI(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:01"
	ip := netip.MustParseAddr("192.0.2.10")
	d := &Daemon{
		deviceRuntime: deviceRuntime{
			neighbors: devices.Neighbors{
				Unique: map[string]devices.ARPBinding{mac: {IP: ip}},
				Multiple: map[string][]devices.ARPBinding{
					"aa:bb:cc:dd:ee:02": {
						{IP: netip.MustParseAddr("192.0.2.11"), Interface: "br0"},
						{IP: netip.MustParseAddr("198.51.100.11"), Interface: "br1"},
					},
				},
			},
		},
		cfg: &model.Config{Clients: []model.Client{{MAC: mac, Name: "My laptop"}}},
	}
	device := func() Device {
		t.Helper()
		for _, got := range d.Devices() {
			if got.MAC == mac {
				return got
			}
		}
		require.FailNowf(t, "device missing", "device %s missing", mac)
		return Device{}
	}
	calls := 0
	d.opt.DeviceNames = func(ctx context.Context, neighbors map[string]netip.Addr) map[string]devices.Name {
		calls++
		require.Equal(t, map[string]netip.Addr{mac: ip}, neighbors, "name discovery must use only unique addresses")
		// This would deadlock if discovery held the daemon lock.
		require.Equal(t, mac, device().MAC, "API snapshot unavailable during discovery")
		return map[string]devices.Name{mac: {Hostname: "published-laptop", Source: "dhcp"}}
	}
	now := time.Now()
	d.refreshDeviceNames(context.Background(), now)
	got := device()
	require.Equal(t, "My laptop", got.Client, "device=%+v", got)
	require.Equal(t, "published-laptop", got.Hostname, "device=%+v", got)
	require.Equal(t, "dhcp", got.HostnameSource, "device=%+v", got)
	require.Equal(t, "My laptop", d.cfg.Clients[0].Name, "client config name mutated")
	require.Equal(t, 1, calls, "API must read cache")
	d.neighbors.Unique = map[string]devices.ARPBinding{mac: {IP: netip.MustParseAddr("192.0.2.20")}}
	require.Empty(t, device().Hostname, "old IP's name reused")
	d.neighbors.Unique = map[string]devices.ARPBinding{mac: {IP: ip}}
	d.opt.DeviceNames = func(context.Context, map[string]netip.Addr) map[string]devices.Name { return nil }
	d.refreshDeviceNames(context.Background(), now.Add(time.Minute))
	require.NotEmpty(t, device().Hostname, "transient source failure erased unexpired cache")
	d.refreshDeviceNames(context.Background(), now.Add(6*time.Minute))
	require.Empty(t, device().Hostname, "expired name retained")
}

func TestDiscoveryDiscardsResultsAfterNeighborChanges(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:01"
	d := &Daemon{deviceRuntime: deviceRuntime{neighbors: devices.Neighbors{Unique: map[string]devices.ARPBinding{mac: {IP: netip.MustParseAddr("192.0.2.10")}}}}}
	d.opt.DeviceNames = func(context.Context, map[string]netip.Addr) map[string]devices.Name {
		d.mu.Lock()
		d.neighbors.Unique = map[string]devices.ARPBinding{mac: {IP: netip.MustParseAddr("192.0.2.20")}}
		d.mu.Unlock()
		return map[string]devices.Name{mac: {Hostname: "old-address", Source: "dns"}}
	}
	d.refreshDeviceNames(context.Background(), time.Now())
	require.Empty(t, d.Devices()[0].Hostname, "late lookup result attached to another address")
	d.neighbors.Unique = map[string]devices.ARPBinding{mac: {IP: netip.MustParseAddr("192.0.2.10")}}
	require.Empty(t, d.Devices()[0].Hostname, "discarded late result resurfaced when the old address returned")
}

func TestDeviceNameWorkerStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &Daemon{}
	calls := 0
	d.opt.DeviceNames = func(ctx context.Context, _ map[string]netip.Addr) map[string]devices.Name {
		deadline, ok := ctx.Deadline()
		if assert.True(t, ok, "discovery lacks bounded context") {
			remaining := time.Until(deadline)
			assert.Greater(t, remaining, time.Duration(0), "discovery lacks bounded context")
			assert.LessOrEqual(t, remaining, 5*time.Second, "discovery lacks bounded context")
		}
		calls++
		cancel()
		return nil
	}
	d.runDeviceNames(ctx)
	require.Equal(t, 1, calls)
}
