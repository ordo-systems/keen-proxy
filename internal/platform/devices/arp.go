// Package devices discovers LAN addresses and optional published hostnames.
package devices

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
)

const arpComplete = "0x2" // ATF_COM: completed ARP entry.

// ARPBinding is an IPv4 neighbor and the selected interface on which it was learned.
type ARPBinding struct {
	IP        netip.Addr
	Interface string
}

// Neighbors is an immutable ARP snapshot. Unique supplies one address per
// MAC for single-IP consumers. In multi-LAN mode, Multiple retains all sorted
// bindings for MACs with more than one IPv4/ingress pair. In single-LAN mode,
// Aliases holds sorted, distinct bindings other than the last row in Unique.
type Neighbors struct {
	Unique   map[string]ARPBinding
	Multiple map[string][]ARPBinding
	Aliases  map[string][]ARPBinding
}

// ReadARP reads completed MAC-to-IPv4 mappings for the selected ingress
// interfaces. multiLAN keeps conflicting addresses separate even when only one
// configured interface is currently eligible.
func ReadARP(path string, interfaces []string, multiLAN bool) (Neighbors, error) {
	f, err := os.Open(path)
	if err != nil {
		return Neighbors{}, err
	}
	defer f.Close()
	return parseARP(f, interfaces, multiLAN)
}

// IPv4Owners maps Unique and Multiple bindings to their MAC. Alias claims can
// mark these owners as ambiguous, but cannot create new owners.
func IPv4Owners(neighbors Neighbors) map[netip.Addr]string {
	return ipv4Owners(neighbors, false)
}

// IPv4OwnersWithAliases checks additional single-LAN claims without changing
// which bindings are eligible for single-IP consumers such as journal names.
func IPv4OwnersWithAliases(neighbors Neighbors) map[netip.Addr]string {
	return ipv4Owners(neighbors, true)
}

func ipv4Owners(neighbors Neighbors, includeAliasOwners bool) map[netip.Addr]string {
	owners := make(map[netip.Addr]string, len(neighbors.Unique))
	add := func(ip netip.Addr, mac string) {
		if previous, present := owners[ip]; present && previous != mac {
			owners[ip] = ""
		} else {
			owners[ip] = mac
		}
	}
	for mac, binding := range neighbors.Unique {
		add(binding.IP, mac)
	}
	for mac, bindings := range neighbors.Multiple {
		for _, binding := range bindings {
			add(binding.IP, mac)
		}
	}
	for mac, bindings := range neighbors.Aliases {
		for _, binding := range bindings {
			if _, known := owners[binding.IP]; known || includeAliasOwners {
				add(binding.IP, mac)
			}
		}
	}
	return owners
}

// ParseARP extracts completed IPv4 neighbors on the selected interfaces.
// Ambiguity handling follows the configuration, never the number of currently
// eligible interfaces: multiLAN keeps conflicting bindings separate, while a
// single-LAN configuration keeps the last completed row per MAC as primary.
// Use ReadARP to distinguish a scan failure from an empty table.
func ParseARP(r io.Reader, interfaces []string, multiLAN bool) Neighbors {
	out, _ := parseARP(r, interfaces, multiLAN)
	return out
}

func parseARP(r io.Reader, interfaces []string, multiLAN bool) (Neighbors, error) {
	out := Neighbors{Unique: make(map[string]ARPBinding)}
	var duplicates map[string][]ARPBinding
	sc := bufio.NewScanner(r)
	sc.Scan() // Header.
	for sc.Scan() {
		// IP address  HW type  Flags  HW address  Mask  Device
		f := strings.Fields(sc.Text())
		if len(f) < 6 || f[2] != arpComplete {
			continue
		}
		idx := slices.Index(interfaces, f[5])
		if idx < 0 {
			continue
		}
		ip, err := netip.ParseAddr(f[0])
		if err != nil || !ip.Is4() {
			continue
		}
		mac, err := net.ParseMAC(f[3])
		if err != nil {
			continue
		}
		key := mac.String()
		binding := ARPBinding{IP: ip, Interface: interfaces[idx]}
		if bindings := duplicates[key]; bindings != nil {
			duplicates[key] = append(bindings, binding)
		} else if previous, ok := out.Unique[key]; ok && previous != binding {
			if duplicates == nil {
				duplicates = make(map[string][]ARPBinding)
			}
			duplicates[key] = []ARPBinding{previous, binding}
		} else {
			out.Unique[key] = binding
			continue
		}
		if multiLAN {
			delete(out.Unique, key)
		} else {
			out.Unique[key] = binding
		}
	}
	if err := sc.Err(); err != nil {
		return Neighbors{}, err
	}
	for mac, bindings := range duplicates {
		slices.SortFunc(bindings, func(a, b ARPBinding) int {
			if c := a.IP.Compare(b.IP); c != 0 {
				return c
			}
			return strings.Compare(a.Interface, b.Interface)
		})
		bindings = slices.Compact(bindings)
		if !multiLAN {
			primary := out.Unique[mac]
			bindings = slices.DeleteFunc(bindings, func(b ARPBinding) bool { return b == primary })
		} else if bindings[0].IP == bindings[len(bindings)-1].IP {
			// The same IPv4 on more than one interface is still unambiguous.
			out.Unique[mac] = bindings[0]
		}
		duplicates[mac] = bindings
	}
	if multiLAN {
		out.Multiple = duplicates
	} else {
		out.Aliases = duplicates
	}
	return out, nil
}
