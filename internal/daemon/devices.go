package daemon

import (
	"net"
	"net/netip"
	"sort"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/devices"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

// Device combines an ARP neighbor, configured client identity, and observed hostname.
type Device struct {
	MAC            string     `json:"mac"`
	IP             string     `json:"ip"`
	Client         string     `json:"client,omitempty"` // configured client name
	Mode           model.Mode `json:"mode,omitempty"`
	Hostname       string     `json:"hostname,omitempty"`
	HostnameSource string     `json:"hostname_source,omitempty"`
	// AddressConflict marks an IPv4 observed on more than one MAC in multi-LAN
	// mode. The compiler suppresses positive learned-MAC policies there.
	AddressConflict bool `json:"address_conflict,omitempty"`
	// BindingUnresolved marks a multi-LAN MAC with no single learned IPv4.
	// It suppresses positive learned-MAC policies, not Off or pinned IPs.
	BindingUnresolved bool `json:"binding_unresolved,omitempty"`
}

// Devices merges current LAN neighbors with configured client names and identities.
func (d *Daemon) Devices() []Device {
	d.mu.Lock()
	defer d.mu.Unlock()
	known := map[string]model.Client{}
	if d.cfg != nil {
		for _, c := range d.cfg.Clients {
			if mac, err := net.ParseMAC(c.MAC); err == nil {
				known[mac.String()] = c
			}
		}
	}
	multiLAN := d.cfg != nil && len(d.cfg.LAN.AdditionalInterfaces) != 0
	var owners map[netip.Addr]string
	if multiLAN {
		owners = devices.IPv4Owners(d.neighbors)
	}
	var out []Device
	for mac, binding := range d.neighbors.Unique {
		ip := binding.IP
		dev := Device{MAC: mac, IP: ip.String()}
		if owner, observed := owners[ip]; observed && owner == "" {
			dev.AddressConflict = true
		}
		if cached, ok := d.deviceNames[mac]; ok && cached.ip == ip && time.Now().Before(cached.expires) {
			dev.Hostname, dev.HostnameSource = cached.name.Hostname, cached.name.Source
		}
		if c, ok := known[mac]; ok {
			dev.Client, dev.Mode = c.Name, c.Mode
		}
		out = append(out, dev)
	}
	if multiLAN {
		for mac := range d.neighbors.Multiple {
			if _, ok := d.neighbors.Unique[mac]; ok {
				continue // The same IPv4 on several interfaces is still one binding.
			}
			// Leave IP empty: an arbitrary address would imply the wrong
			// network policy or suggest that the address can be pinned.
			dev := Device{MAC: mac, BindingUnresolved: true}
			if c, ok := known[mac]; ok {
				dev.Client, dev.Mode = c.Name, c.Mode
			}
			out = append(out, dev)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, _ := netip.ParseAddr(out[i].IP)
		b, _ := netip.ParseAddr(out[j].IP)
		if a.IsValid() != b.IsValid() {
			return a.IsValid()
		}
		if a != b {
			return a.Less(b)
		}
		return out[i].MAC < out[j].MAC
	})
	return out
}

// readNeighbors builds the ARP snapshot for the eligible LAN interfaces.
func (d *Daemon) readNeighbors(ingress []string, multiLAN bool) devices.Neighbors {
	n, err := devices.ReadARP(d.opt.ARPPath, ingress, multiLAN)
	if err != nil {
		d.log.Warn("ARP unavailable, clients without static IP are excluded", "err", err)
		return devices.Neighbors{Unique: map[string]devices.ARPBinding{}}
	}
	return n
}
