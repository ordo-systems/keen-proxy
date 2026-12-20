package daemon

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
)

const journalSnapshotMAC = "02:00:00:00:00:ab"

func journalSnapshotFixture(ip netip.Addr, until time.Time) *Daemon {
	return &Daemon{
		deviceRuntime: deviceRuntime{
			neighbors:      devices.Neighbors{Unique: map[string]devices.ARPBinding{journalSnapshotMAC: {IP: ip}}},
			observedOwners: map[netip.Addr]string{ip: journalSnapshotMAC},
			observedUntil:  until,
			routerLabels:   map[string]string{journalSnapshotMAC: "Router label"},
			labelsUntil:    until,
			deviceNames: map[string]cachedDeviceName{
				journalSnapshotMAC: {name: devices.Name{Hostname: "local-name"}, ip: ip, expires: until},
			},
		},
	}
}

func TestJournalClientSnapshotPublication(t *testing.T) {
	const mac, otherMAC = journalSnapshotMAC, "02:00:00:00:00:cd"
	ip := netip.MustParseAddr("192.0.2.10")
	otherIP := netip.MustParseAddr("192.0.2.11")
	wall := time.Now()
	// An entry expired at publication can still be fresh to the reader's clock.
	publishAt := wall.Add(time.Hour)
	freshUntil := publishAt.Add(time.Minute)
	atLimit := strings.Repeat("\u00e9", 126) + "x"
	setClients := func(clients ...model.Client) func(*Daemon) {
		return func(d *Daemon) { d.live.Store(&model.Config{Clients: clients}) }
	}
	for _, tt := range []struct {
		name        string
		change      func(*Daemon)
		want        string
		wantNoOwner bool
	}{
		{name: "normalized_latest_manual", change: setClients(
			model.Client{MAC: mac, Name: "Earlier"},
			model.Client{MAC: "02-00-00-00-00-AB", Name: "Latest"},
		), want: "Latest"},
		{name: "manual_byte_limit", change: setClients(model.Client{MAC: mac, Name: atLimit}), want: atLimit},
		{name: "manual_over_byte_limit", change: setClients(model.Client{MAC: mac, Name: atLimit + "x"}), want: "Router label"},
		{name: "unsafe_manual_names", change: setClients(
			model.Client{MAC: mac, Name: "Safe"},
			model.Client{MAC: mac, Name: "\nUnsafe"},
			model.Client{MAC: mac, Name: "Unsafe\u202e"},
		), want: "Safe"},
		{name: "invalid_manual_mac", change: setClients(model.Client{MAC: "invalid", Name: "Ignored"}), want: "Router label"},
		{name: "empty_latest_manual", change: setClients(
			model.Client{MAC: mac, Name: "Earlier"},
			model.Client{MAC: mac, Name: ""},
		), want: "Router label"},
		{name: "expired_router_label", change: func(d *Daemon) {
			d.labelsUntil = wall.Add(-time.Minute)
		}, want: "local-name"},
		{name: "local_address_changed", change: func(d *Daemon) {
			delete(d.routerLabels, mac)
			d.deviceNames[mac] = cachedDeviceName{name: devices.Name{Hostname: "old-name"}, ip: otherIP, expires: freshUntil}
		}},
		{name: "local_expired_at_publication", change: func(d *Daemon) {
			delete(d.routerLabels, mac)
			d.deviceNames[mac] = cachedDeviceName{name: devices.Name{Hostname: "old-name"}, ip: ip, expires: publishAt.Add(-time.Minute)}
		}},
		{name: "local_at_deadline", change: func(d *Daemon) {
			delete(d.routerLabels, mac)
			d.deviceNames[mac] = cachedDeviceName{name: devices.Name{Hostname: "old-name"}, ip: ip, expires: publishAt}
		}},
		{name: "missing_local_name", change: func(d *Daemon) {
			delete(d.routerLabels, mac)
			delete(d.deviceNames, mac)
		}},
		{name: "unobserved_owner", change: func(d *Daemon) {
			delete(d.observedOwners, ip)
		}, wantNoOwner: true},
		{name: "changed_owner", change: func(d *Daemon) {
			d.observedOwners[ip] = otherMAC
		}, wantNoOwner: true},
		{name: "ambiguous_owner", change: func(d *Daemon) {
			d.neighbors.Unique[otherMAC] = devices.ARPBinding{IP: ip}
			d.observedOwners[ip] = ""
		}, wantNoOwner: true},
		{name: "alias_cannot_create_owner", change: func(d *Daemon) {
			d.neighbors.Unique[mac] = devices.ARPBinding{IP: otherIP}
			d.neighbors.Aliases = map[string][]devices.ARPBinding{mac: {{IP: ip}}}
		}, wantNoOwner: true},
		{name: "expired_observation", change: func(d *Daemon) {
			d.observedUntil = wall.Add(-time.Minute)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := journalSnapshotFixture(ip, freshUntil)
			tt.change(d)
			d.mu.Lock()
			d.publishClientsLocked(publishAt)
			d.mu.Unlock()
			if got := d.clientName(ip); got != tt.want {
				t.Errorf("journal name = %q, want %q", got, tt.want)
			}
			if tt.wantNoOwner {
				if _, exists := d.journalClients.Load().owners[ip]; exists {
					t.Error("published an owner for an ineligible address")
				}
			}
		})
	}
}

func TestJournalClientSnapshotConcurrentReads(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.10")
	now := time.Now()
	d := journalSnapshotFixture(ip, now.Add(time.Hour))
	d.mu.Lock()
	d.publishClientsLocked(now)
	d.routerLabels[journalSnapshotMAC] = "Replacement"

	first := make(chan string, 1)
	start := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		first <- d.clientName(ip)
		<-start
		for range 128 {
			if got := d.clientName(ip); got != "Router label" && got != "Replacement" {
				t.Errorf("journal read returned an unpublished name %q", got)
				return
			}
		}
	}()
	select {
	case got := <-first:
		if got != "Router label" {
			t.Errorf("editing the source changed the published name to %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Error("journal read blocked while the publisher held the daemon lock")
	}
	d.mu.Unlock()
	close(start)
	for i := range 128 {
		d.mu.Lock()
		if i%2 == 0 {
			d.routerLabels[journalSnapshotMAC] = "Router label"
		} else {
			d.routerLabels[journalSnapshotMAC] = "Replacement"
		}
		d.publishClientsLocked(now)
		d.mu.Unlock()
	}
	<-done
	if got := d.clientName(ip); got != "Replacement" {
		t.Errorf("latest publication has name %q, want Replacement", got)
	}
}
