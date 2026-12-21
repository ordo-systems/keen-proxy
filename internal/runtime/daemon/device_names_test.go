package daemon

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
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

func TestDeviceNameRefreshPublication(t *testing.T) {
	const stable, moved, added = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"
	stableIP := netip.MustParseAddr("192.0.2.1")
	movedIP := netip.MustParseAddr("192.0.2.2")
	newIP := netip.MustParseAddr("192.0.2.3")
	addedIP := netip.MustParseAddr("192.0.2.4")
	checkName := func(t *testing.T, d *Daemon, mac, host, source, label string) {
		t.Helper()
		for _, row := range d.Devices() {
			if row.MAC != mac {
				continue
			}
			assert.Equal(t, host, row.Hostname, "device %s hostname", mac)
			assert.Equal(t, source, row.HostnameSource, "device %s hostname source", mac)
			assert.Equal(t, label, row.RouterLabel, "device %s router label", mac)
			return
		}
		assert.Failf(t, "device missing", "device %s missing", mac)
	}

	t.Run("publishes only matching owners after a cancellable lookup", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			now := time.Now()
			parent, cancel := context.WithCancel(t.Context())
			defer cancel()
			d := &Daemon{
				deviceRuntime: deviceRuntime{
					neighbors: devices.Neighbors{Unique: map[string]devices.ARPBinding{
						stable: {IP: stableIP}, moved: {IP: movedIP},
					}},
					observedOwners: map[netip.Addr]string{stableIP: stable},
					observedUntil:  now.Add(time.Hour),
				},
			}
			d.readLabels = func(ctx context.Context) map[string]string {
				_, bounded := ctx.Deadline()
				assert.False(t, bounded, "label read did not receive the unbounded active parent context")
				assert.NoError(t, ctx.Err(), "label read did not receive the unbounded active parent context")
				checkName(t, d, stable, "", "", "")
				time.Sleep(time.Second) // Virtual time: label work must not spend the lookup budget.
				return map[string]string{stable: "Desk"}
			}
			started, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			d.opt.DeviceNames = func(ctx context.Context, peers map[string]netip.Addr) map[string]devices.Name {
				deadline, ok := ctx.Deadline()
				assert.True(t, ok && deadline.Equal(now.Add(6*time.Second)), "lookup deadline = %v, want five seconds after label read", deadline)
				assert.Equal(t, map[string]netip.Addr{stable: stableIP, moved: movedIP}, peers, "lookup peers")
				close(started)
				<-resume
				assert.Same(t, context.Canceled, ctx.Err(), "lookup context error after parent cancellation")
				return map[string]devices.Name{
					stable: {Hostname: "desk-host", Source: "dhcp"},
					moved:  {Hostname: "old-owner", Source: "dns"},
					added:  {Hostname: "unexpected-owner", Source: "dns"},
				}
			}
			go func() {
				defer close(done)
				d.refreshDeviceNames(parent, now)
			}()
			<-started
			// Publication must use the current neighbor table, not a stale lookup snapshot.
			d.mu.Lock()
			d.neighbors.Unique = map[string]devices.ARPBinding{
				stable: {IP: stableIP}, moved: {IP: newIP}, added: {IP: addedIP},
			}
			d.mu.Unlock()
			checkName(t, d, stable, "", "", "")
			cancel()
			close(resume)
			<-done
			checkName(t, d, stable, "desk-host", "dhcp", "Desk")
			checkName(t, d, moved, "", "", "")
			checkName(t, d, added, "", "", "")
			require.Equal(t, "Desk", d.clientName(stableIP), "published event identity")
		})
	})

	t.Run("retains misses only until the original expiry", func(t *testing.T) {
		now := time.Now()
		d := &Daemon{
			deviceRuntime: deviceRuntime{neighbors: devices.Neighbors{Unique: map[string]devices.ARPBinding{stable: {IP: stableIP}}}},
		}
		for _, tc := range []struct {
			name              string
			age               time.Duration
			labels            map[string]string
			names             map[string]devices.Name
			host, from, label string
		}{
			{"initial", 0, map[string]string{stable: "Desk"}, map[string]devices.Name{stable: {Hostname: "desk-host", Source: "dhcp"}}, "desk-host", "dhcp", "Desk"},
			{"miss", 4 * time.Minute, nil, nil, "desk-host", "dhcp", "Desk"},
			{"at expiry", 5 * time.Minute, nil, nil, "", "", ""},
			{"recovered", 6 * time.Minute, map[string]string{stable: "Office"}, map[string]devices.Name{stable: {Hostname: "office-host", Source: "dns"}}, "office-host", "dns", "Office"},
			{"empty labels", 7 * time.Minute, map[string]string{}, nil, "office-host", "dns", ""},
		} {
			// Each step depends on the preceding refresh, so run them as one scenario.
			t.Logf("refresh step: %s", tc.name)
			var lookupCtx context.Context
			d.readLabels = func(context.Context) map[string]string { return tc.labels }
			d.opt.DeviceNames = func(ctx context.Context, _ map[string]netip.Addr) map[string]devices.Name {
				lookupCtx = ctx
				return tc.names
			}
			// Advance the refresh clock, not the clock that filters the API projection,
			// so an unpruned name at the exact boundary is still visible to this test.
			d.refreshDeviceNames(t.Context(), now.Add(tc.age))
			checkName(t, d, stable, tc.host, tc.from, tc.label)
			require.NotNil(t, lookupCtx, "lookup context was not released when refresh returned")
			require.Same(t, context.Canceled, lookupCtx.Err(), "lookup context was not released when refresh returned")
		}
		// Moving a MAC must evict its still-fresh name, not merely hide it
		// while the device is displayed at its new address.
		d.neighbors.Unique = map[string]devices.ARPBinding{stable: {IP: newIP}}
		d.refreshDeviceNames(t.Context(), now.Add(8*time.Minute))
		d.neighbors.Unique = map[string]devices.ARPBinding{stable: {IP: stableIP}}
		checkName(t, d, stable, "", "", "")
	})
}
