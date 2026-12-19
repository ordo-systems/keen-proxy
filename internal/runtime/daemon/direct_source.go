package daemon

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// ErrDirectSourceInventory means local address assignment could not be verified.
var ErrDirectSourceInventory = errors.New("router source address inventory unavailable")

// ErrDirectSourceUnavailable means a draft specifies an address not assigned to the router.
var ErrDirectSourceUnavailable = errors.New("Direct source address is not assigned to the router")

// DirectSourceAddress is an eligible local address assigned to a router interface.
type DirectSourceAddress struct {
	Address   string `json:"address"`
	Interface string `json:"interface"`
}

// DirectSources reports address assignment, not upstream reachability or NAT behavior.
func (d *Daemon) DirectSources() ([]DirectSourceAddress, error) {
	return d.readDirectSources()
}

// DirectSourceAddresses reads eligible assignments from the current host.
// Its errors retain OS causes; use ErrDirectSourceInventory for public reports.
func DirectSourceAddresses() ([]DirectSourceAddress, error) {
	return collectDirectSourceAddresses(net.Interfaces, (*net.Interface).Addrs)
}

func collectDirectSourceAddresses(interfaces func() ([]net.Interface, error), addrs func(*net.Interface) ([]net.Addr, error)) ([]DirectSourceAddress, error) {
	links, err := interfaces()
	if err != nil {
		return nil, fmt.Errorf("%w: list router interfaces: %w", ErrDirectSourceInventory, err)
	}
	rows := []DirectSourceAddress{}
	for _, link := range links {
		addresses, err := addrs(&link)
		if err != nil {
			return nil, fmt.Errorf("%w: list addresses for interface index %d: %w", ErrDirectSourceInventory, link.Index, err)
		}
		for _, address := range addresses {
			prefix, ok := address.(*net.IPNet)
			if !ok {
				continue
			}
			ip, _ := netip.AddrFromSlice(prefix.IP)
			if _, bits := prefix.Mask.Size(); bits == 32 {
				ip = ip.Unmap()
			}
			if model.IsDirectSourceAddress(ip) {
				rows = append(rows, DirectSourceAddress{Address: ip.String(), Interface: link.Name})
			}
		}
	}
	slices.SortFunc(rows, func(a, b DirectSourceAddress) int {
		return cmp.Or(cmp.Compare(a.Address, b.Address), cmp.Compare(a.Interface, b.Interface))
	})
	return slices.Compact(rows), nil
}

// configuredDirectSources indexes explicit bindings by canonical address,
// retaining the first field for validation messages. Inheritance adds no addresses.
func configuredDirectSources(cfg *model.Config) map[string]string {
	var sources map[string]string
	add := func(kind string, i int, source model.DirectSource) {
		for j, address := range [2]string{source.IPv4, source.IPv6} {
			if address == "" || sources[address] != "" {
				continue
			}
			if sources == nil {
				sources = make(map[string]string)
			}
			sources[address] = fmt.Sprintf("%s[%d].direct_source_ipv%d", kind, i, 4+2*j)
		}
	}
	for i, network := range cfg.Networks {
		add("networks", i, network.DirectSource())
	}
	for i, client := range cfg.Clients {
		add("clients", i, client.DirectSource(model.Network{}))
	}
	return sources
}

func directSourceAddressSet(addresses []DirectSourceAddress) map[string]bool {
	set := make(map[string]bool, len(addresses))
	for _, row := range addresses {
		set[row.Address] = true
	}
	return set
}

// ValidateDirectSources checks a syntax-validated draft against the current local
// inventory. Do not call it for saved activation or rollback: a missing address
// must not discard the binding or prevent unrelated traffic from starting.
func ValidateDirectSources(cfg *model.Config, inventory func() ([]DirectSourceAddress, error)) error {
	sources := configuredDirectSources(cfg)
	if len(sources) == 0 {
		return nil
	}
	addresses, err := inventory()
	if err != nil {
		return ErrDirectSourceInventory
	}
	local := directSourceAddressSet(addresses)
	for _, address := range slices.Sorted(maps.Keys(sources)) {
		if !local[address] {
			return fmt.Errorf("%s: %w: %s", sources[address], ErrDirectSourceUnavailable, address)
		}
	}
	return nil
}

// DirectSourceStatus reports availability of an explicit binding in the applied
// configuration. It does not imply that every policy uses the binding.
type DirectSourceStatus struct {
	Address string `json:"address"`
	State   string `json:"state"`
}

func (d *Daemon) directSourceStatus(cfg *model.Config) []DirectSourceStatus {
	sources := configuredDirectSources(cfg)
	if len(sources) == 0 {
		return nil
	}
	addresses, err := d.DirectSources()
	local := directSourceAddressSet(addresses)
	status := make([]DirectSourceStatus, 0, len(sources))
	for _, address := range slices.Sorted(maps.Keys(sources)) {
		state := "unavailable"
		if err != nil {
			state = "inventory_unavailable"
		} else if local[address] {
			state = "available"
		}
		status = append(status, DirectSourceStatus{Address: address, State: state})
	}
	return status
}
