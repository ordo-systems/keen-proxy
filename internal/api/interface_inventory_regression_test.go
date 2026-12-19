package api

import (
	"errors"
	"net"
	"net/netip"
	"reflect"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestRouterInterfaceInventoryAddressSources(t *testing.T) {
	links := []net.Interface{
		{Index: 1, Name: "z-replacement", Flags: net.FlagUp},
		{Index: 2, Name: "empty"},
		{Index: 3, Name: "lo", Flags: net.FlagLoopback},
		{Index: 4, Name: "a-bridge"},
	}
	topology := interfaceTopology{
		links: map[int]kernelInterface{
			1: {name: "gone", kind: "bridge"},
			2: {name: "empty", kind: "bridge"},
			4: {name: "a-bridge", kind: "bridge"},
		},
		ipv4Addrs: map[int][]interfaceAddress{
			1: {{prefix: netip.MustParsePrefix("192.0.2.8/24"), usableSubnet: true}},
			4: {
				{prefix: netip.MustParsePrefix("198.51.100.6/25"), usableSubnet: true},
				{prefix: netip.MustParsePrefix("198.51.100.65/26"), usableSubnet: true},
				{prefix: netip.MustParsePrefix("198.51.100.44/24"), usableSubnet: true},
				{prefix: netip.MustParsePrefix("198.51.100.22/24"), usableSubnet: true},
			},
		},
		defaults:    map[int]bool{1: true},
		routesKnown: true,
	}
	ndm := map[netip.Addr]ndmInterface{
		netip.MustParseAddr("192.0.2.8"):     {record: 1, label: "Not an interface prefix", wireguard: true},
		netip.MustParseAddr("192.0.2.9"):     {record: 2, label: "Replacement"},
		netip.MustParseAddr("198.51.100.65"): {record: 3, systemName: "a-bridge", label: "Firmware uplink", defaultGW: true},
	}
	var calls []string
	fallback := func(link *net.Interface) ([]net.Addr, error) {
		calls = append(calls, link.Name)
		if link.Name == "z-replacement" {
			return []net.Addr{
				&net.IPAddr{IP: net.IPv4(192, 0, 2, 8)},
				&net.IPNet{IP: net.IPv4(192, 0, 2, 9), Mask: net.CIDRMask(32, 32)},
			}, nil
		}
		return nil, nil
	}
	want := []routerInterface{
		{Name: "a-bridge", Kind: "bridge", Role: "wan", IPv4Subnets: []string{"198.51.100.0/24", "198.51.100.0/25", "198.51.100.64/26"}},
		{Name: "empty", Kind: "bridge", Role: "lan"},
		{Name: "z-replacement", Up: true, Label: "Replacement"},
	}
	if got := interfaceInventory(links, topology, ndm, model.LAN{}, fallback); !reflect.DeepEqual(got, want) {
		t.Errorf("inventory = %+v, want %+v", got, want)
	}
	if wantCalls := []string{"z-replacement", "lo"}; !reflect.DeepEqual(calls, wantCalls) {
		t.Errorf("fallback calls = %v, want %v", calls, wantCalls)
	}

	calls = nil
	want[0].Role = "lan"
	want[2].Label = ""
	if got := interfaceInventory(links, topology, map[netip.Addr]ndmInterface{}, model.LAN{}, fallback); !reflect.DeepEqual(got, want) {
		t.Errorf("inventory without NDM = %+v, want %+v", got, want)
	}
	if len(calls) != 0 {
		t.Errorf("fallback called without NDM: %v", calls)
	}
}

func TestRouterInterfaceInventoryIncompleteAddresses(t *testing.T) {
	links := []net.Interface{
		{Index: 1, Name: "lookup-error"},
		{Index: 2, Name: "label-only"},
		{Index: 3, Name: "wan-hint"},
		{Index: 4, Name: "wg-hint"},
	}
	topology := interfaceTopology{
		links: map[int]kernelInterface{
			1: {name: "lookup-error", kind: "bridge"},
			2: {name: "label-only", kind: "bridge"},
			3: {name: "wan-hint", kind: "bridge"},
			4: {name: "wg-hint", kind: "bridge"},
		},
		routesKnown: true,
	}
	ndm := map[netip.Addr]ndmInterface{
		netip.MustParseAddr("192.0.2.1"): {record: 1, defaultGW: true},
		netip.MustParseAddr("192.0.2.2"): {record: 2, label: "Requires a complete lookup"},
		netip.MustParseAddr("192.0.2.3"): {record: 3, systemName: "wan-hint", defaultGW: true},
		netip.MustParseAddr("192.0.2.4"): {record: 4, wireguard: true},
	}
	var calls []string
	fallback := func(link *net.Interface) ([]net.Addr, error) {
		calls = append(calls, link.Name)
		addrs := []net.Addr{&net.IPNet{IP: net.IPv4(192, 0, 2, byte(link.Index)), Mask: net.CIDRMask(24, 32)}}
		if link.Name == "lookup-error" {
			return addrs, errors.New("incomplete address lookup")
		}
		return addrs, nil
	}
	want := []routerInterface{
		{Name: "label-only", Kind: "bridge", Role: "lan"},
		{Name: "lookup-error", Kind: "bridge", Role: "lan"},
		{Name: "wan-hint", Kind: "bridge"},
		{Name: "wg-hint", Kind: "bridge"},
	}
	if got := interfaceInventory(links, topology, ndm, model.LAN{}, fallback); !reflect.DeepEqual(got, want) {
		t.Errorf("inventory = %+v, want %+v", got, want)
	}
	if wantCalls := []string{"lookup-error", "label-only", "wan-hint", "wg-hint"}; !reflect.DeepEqual(calls, wantCalls) {
		t.Errorf("fallback calls = %v, want %v", calls, wantCalls)
	}
}

func TestRouterInterfaceInventoryAmbiguity(t *testing.T) {
	links := []net.Interface{
		{Index: 1, Name: "labels"},
		{Index: 2, Name: "first"},
		{Index: 3, Name: "lo", Flags: net.FlagLoopback},
		{Index: 4, Name: "last"},
		{Index: 5, Name: "repeated"},
	}
	p1 := interfaceAddress{prefix: netip.MustParsePrefix("192.0.2.1/32")}
	p2 := interfaceAddress{prefix: netip.MustParsePrefix("192.0.2.2/32")}
	p3 := interfaceAddress{prefix: netip.MustParsePrefix("192.0.2.3/32")}
	p4 := interfaceAddress{prefix: netip.MustParsePrefix("192.0.2.4/32")}
	p5 := interfaceAddress{prefix: netip.MustParsePrefix("192.0.2.5/32")}
	p6 := interfaceAddress{prefix: netip.MustParsePrefix("192.0.2.6/32")}
	topology := interfaceTopology{
		links: map[int]kernelInterface{
			1: {name: "labels", kind: "bridge"}, 2: {name: "first"}, 3: {name: "lo"},
			4: {name: "last"}, 5: {name: "repeated"},
		},
		ipv4Addrs:   map[int][]interfaceAddress{1: {p1, p2, p3}, 2: {p4, p5}, 3: {p4, p5}, 4: {p5}, 5: {p6, p6}},
		routesKnown: true,
	}
	ndm := map[netip.Addr]ndmInterface{
		p1.prefix.Addr(): {record: 1, label: "One", defaultGW: true},
		p2.prefix.Addr(): {record: 2, label: "Two"},
		p3.prefix.Addr(): {record: 3, label: "Three"},
		p4.prefix.Addr(): {record: 4, label: "Also owned by loopback"},
		p5.prefix.Addr(): {record: 5, label: "Owned by three links"},
		p6.prefix.Addr(): {record: 6, label: "Repeated on one link"},
	}
	want := []routerInterface{
		{Name: "first"},
		{Name: "labels", Kind: "bridge"},
		{Name: "last"},
		{Name: "repeated", Label: "Repeated on one link"},
	}
	if got := interfaceInventory(links, topology, ndm, model.LAN{}, nil); !reflect.DeepEqual(got, want) {
		t.Fatalf("inventory = %+v, want %+v", got, want)
	}
}

func TestRouterInterfaceInventoryEmpty(t *testing.T) {
	for _, links := range [][]net.Interface{nil, {{Name: "lo", Flags: net.FlagLoopback}}} {
		got := interfaceInventory(links, interfaceTopology{}, nil, model.LAN{}, nil)
		if got == nil || len(got) != 0 {
			t.Errorf("inventory = %#v for links %v, want a non-nil empty slice", got, links)
		}
	}
}
