package daemon

import (
	"maps"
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
	RoutingSource  string     `json:"routing_source,omitempty"`
	Hostname       string     `json:"hostname,omitempty"`
	RouterLabel    string     `json:"router_label,omitempty"`
	HostnameSource string     `json:"hostname_source,omitempty"`
	// AddressConflict marks an IPv4 observed on more than one MAC in multi-LAN
	// mode. The compiler suppresses positive learned-MAC policies there.
	AddressConflict bool `json:"address_conflict,omitempty"`
	// BindingUnresolved marks a multi-LAN MAC with no single learned IPv4.
	// It suppresses positive learned-MAC policies, not Off or pinned IPs.
	BindingUnresolved bool `json:"binding_unresolved,omitempty"`
	// Online is set only on a configured projection with no ARP row.
	// Its absence keeps the discovery semantics of a real neighbor.
	Online *bool `json:"online,omitempty"`
}

// Devices merges current LAN neighbors with configured client names and identities.
func (d *Daemon) Devices() []Device {
	d.mu.Lock()
	defer d.mu.Unlock()
	known := map[string]model.Client{}
	var ndmsMembers map[string]string
	if d.cfg != nil {
		ndmsMembers = d.ndms.acceptedFor(d.cfg).members
		for _, c := range d.cfg.Clients {
			if mac, err := net.ParseMAC(c.MAC); err == nil {
				known[mac.String()] = c
			}
		}
	}
	neighbors := d.neighbors
	var owners map[netip.Addr]string
	if d.cfg != nil && len(d.cfg.LAN.AdditionalInterfaces) != 0 {
		owners = devices.IPv4Owners(neighbors)
	} else {
		neighbors.Multiple = nil
	}

	out, seen := d.discoveredDevicesLocked(neighbors, owners, known, ndmsMembers)
	out = appendPinnedNDMSDevices(out, seen, known, ndmsMembers)
	// Sampling after the pinned projection avoids using labels that expired
	// while that projection was built.
	if time.Now().Before(d.labelsUntil) {
		out = appendLabeledDevices(out, seen, known, d.routerLabels)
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

// discoveredDevicesLocked returns the learned rows and their MAC index without
// choosing an address for a MAC with several distinct IPv4s.
func (d *Daemon) discoveredDevicesLocked(neighbors devices.Neighbors, owners map[netip.Addr]string, known map[string]model.Client, ndmsMembers map[string]string) ([]Device, map[string]bool) {
	var out []Device
	seen := make(map[string]bool, len(neighbors.Unique)+len(neighbors.Multiple))
	for mac, binding := range neighbors.Unique {
		seen[mac] = true
		ip := binding.IP
		dev := Device{MAC: mac, IP: ip.String()}
		if owner, observed := owners[ip]; observed && owner == "" {
			dev.AddressConflict = true
		}
		if cached, ok := d.deviceNames[mac]; ok && cached.ip == ip && time.Now().Before(cached.expires) {
			dev.Hostname, dev.HostnameSource = cached.name.Hostname, cached.name.Source
		}
		dev.setRouting(known, ndmsMembers)
		out = append(out, dev)
	}
	for mac := range neighbors.Multiple {
		if _, ok := neighbors.Unique[mac]; ok {
			continue // The same IPv4 on several interfaces is still one binding.
		}
		seen[mac] = true
		dev := Device{MAC: mac, BindingUnresolved: true}
		dev.setRouting(known, ndmsMembers)
		out = append(out, dev)
	}
	return out, seen
}

// appendPinnedNDMSDevices projects only pinned clients with an effective NDMS
// policy, and indexes those rows so labels cannot create a duplicate.
func appendPinnedNDMSDevices(out []Device, seen map[string]bool, known map[string]model.Client, ndmsMembers map[string]string) []Device {
	for mac, cl := range known {
		if cl.IP == "" || seen[mac] || cl.Mode != model.ModeInherit || cl.Target != "" {
			continue
		}
		if _, member := ndmsMembers[mac]; !member {
			continue
		}
		online := false
		dev := Device{MAC: mac, IP: cl.IP, Online: &online}
		dev.setRouting(known, ndmsMembers)
		seen[mac] = true
		out = append(out, dev)
	}
	return out
}

// appendLabeledDevices can describe an offline configured MAC but never invents
// a neighbor or an effective NDMS policy.
func appendLabeledDevices(out []Device, seen map[string]bool, known map[string]model.Client, labels map[string]string) []Device {
	for mac, cl := range known {
		if !seen[mac] && labels[mac] != "" {
			online := false
			out = append(out, Device{MAC: mac, Client: cl.Name, IP: cl.IP, Online: &online})
		}
	}
	for i := range out {
		out[i].RouterLabel = labels[out[i].MAC]
	}
	return out
}

func (dev *Device) setRouting(manual map[string]model.Client, ndmsMembers map[string]string) {
	var pinned bool
	if cl, ok := manual[dev.MAC]; ok {
		if cl.Mode != model.ModeInherit || cl.Target != "" {
			dev.Client, dev.Mode, dev.RoutingSource = cl.Name, cl.Mode, "manual"
			return
		}
		// An identity-only row keeps its name but leaves routing to NDMS or
		// the network, so resetting an override does not pin an inherit.
		dev.Client = cl.Name
		pinned = cl.IP != ""
	}
	if id, known := ndmsMembers[dev.MAC]; known {
		if id == "" {
			dev.Mode, dev.RoutingSource = model.ModeOff, "ndms"
			return
		}
		// A pinned address bypasses learned-MAC ambiguity in the compiler,
		// so report the same effective Split here.
		if pinned || (!dev.BindingUnresolved && !dev.AddressConflict) {
			dev.Mode, dev.RoutingSource = model.ModeSplit, "ndms"
			return
		}
	}
	dev.RoutingSource = "network"
}

// readNeighbors builds the ARP snapshot for the eligible LAN interfaces.
func (d *Daemon) readNeighbors(ingress []string, multiLAN bool) devices.Neighbors {
	n, err := d.observeNeighbors(ingress, multiLAN)
	if err != nil {
		d.log.Warn("ARP unavailable, clients without static IP are excluded", "err", err)
		return devices.Neighbors{Unique: map[string]devices.ARPBinding{}}
	}
	return n
}

// observeNeighbors refreshes journal ownership evidence even if routing keeps
// the previous snapshot, and distinguishes unavailable ARP from an empty table.
func (d *Daemon) observeNeighbors(ingress []string, multiLAN bool) (devices.Neighbors, error) {
	n, err := devices.ReadARP(d.opt.ARPPath, ingress, multiLAN)
	if err != nil {
		d.journalClients.Store(nil)
		d.observedOwners, d.observedUntil = nil, time.Time{}
		return devices.Neighbors{}, err
	}
	// Routing can roll back to an older neighbor table. Never reuse that
	// table as evidence of who currently holds a source address.
	owners := devices.IPv4Owners(n)
	if !maps.Equal(owners, d.observedOwners) {
		d.journalClients.Store(nil)
	}
	d.observedOwners = owners
	d.observedUntil = time.Now().Add(2 * d.opt.WatchInterval)
	return n, nil
}
