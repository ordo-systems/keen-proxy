package daemon

import (
	"context"
	"net/netip"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
)

// cachedDeviceName expires observations and prevents reuse after an address change.
type cachedDeviceName struct {
	name    devices.Name
	ip      netip.Addr
	expires time.Time
}

// validFor reports whether the cached name still belongs to ip at now.
func (c cachedDeviceName) validFor(ip netip.Addr, now time.Time) bool {
	return c.ip == ip && now.Before(c.expires)
}

// runDeviceNames refreshes labels independently of API calls and routing work.
func (d *Daemon) runDeviceNames(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		d.refreshDeviceNames(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Snapshot and publish under the lock; CLI/DNS work always runs outside it.
func (d *Daemon) refreshDeviceNames(ctx context.Context, now time.Time) {
	neighbors := d.snapshotDeviceNameIPs()
	var labels map[string]string
	if !d.opt.NativeOpenWrt && d.readLabels != nil {
		labels = d.readLabels(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	lookup := d.opt.DeviceNames
	if lookup == nil {
		lookup = devices.NewNameLookup(func() bool { return !d.opt.NativeOpenWrt && ndmsPlatformReady() })
	}
	names := lookup(ctx, neighbors)
	d.mu.Lock()
	defer d.mu.Unlock()
	defer d.publishClientsLocked(now)
	if labels != nil || !now.Before(d.labelsUntil) {
		d.routerLabels = labels
		d.labelsUntil = now.Add(5 * time.Minute)
	}
	d.updateDeviceNameCacheLocked(now, neighbors, names)
}

// The daemon replaces the neighbor table as a unit, so project just the unique
// bindings from the captured table after releasing the lock.
func (d *Daemon) snapshotDeviceNameIPs() map[string]netip.Addr {
	d.mu.Lock()
	unique := d.neighbors.Unique
	d.mu.Unlock()
	var neighbors map[string]netip.Addr
	if unique != nil {
		neighbors = make(map[string]netip.Addr, len(unique))
		for mac, b := range unique {
			neighbors[mac] = b.IP
		}
	}
	return neighbors
}

// Drop stale cache entries and accept only names still bound to their queried IPs.
func (d *Daemon) updateDeviceNameCacheLocked(now time.Time, neighbors map[string]netip.Addr, names map[string]devices.Name) {
	if d.deviceNames == nil {
		d.deviceNames = map[string]cachedDeviceName{}
	}
	for mac, cached := range d.deviceNames {
		if !cached.validFor(d.neighbors.Unique[mac].IP, now) {
			delete(d.deviceNames, mac)
		}
	}
	for mac, name := range names {
		ip, ok := neighbors[mac]
		if ok && d.neighbors.Unique[mac].IP == ip {
			d.deviceNames[mac] = cachedDeviceName{name: name, ip: ip, expires: now.Add(5 * time.Minute)}
		}
	}
}
