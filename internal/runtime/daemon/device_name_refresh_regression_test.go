package daemon

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
				assert.Equal(t, context.Canceled, ctx.Err(), "lookup context error after parent cancellation")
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
			require.Equal(t, context.Canceled, lookupCtx.Err(), "lookup context was not released when refresh returned")
		}
		// Moving a MAC must evict its still-fresh name, not merely hide it
		// while the device is displayed at its new address.
		d.neighbors.Unique = map[string]devices.ARPBinding{stable: {IP: newIP}}
		d.refreshDeviceNames(t.Context(), now.Add(8*time.Minute))
		d.neighbors.Unique = map[string]devices.ARPBinding{stable: {IP: stableIP}}
		checkName(t, d, stable, "", "", "")
	})
}
