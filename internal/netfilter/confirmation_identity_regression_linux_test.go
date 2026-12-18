package netfilter

import (
	"net"
	"reflect"
	"testing"

	"github.com/vishvananda/netlink"
)

func TestConfirmationLinkIdentityHardwareAddresses(t *testing.T) {
	const index = 7
	addrs := map[int][]netlink.Addr{index: {testIPv4("192.0.2.7/24")}}
	wantIdentity := lanLinkIdentity{
		Name: "fixture-port", Type: "device", MAC: "02:00:00:00:00:07",
		Index: index, Addresses: []string{"192.0.2.7/24@0"},
	}
	for _, tt := range []struct {
		name string
		mac  net.HardwareAddr
		want lanLinkIdentity
	}{
		{"missing hardware address", nil, lanLinkIdentity{}},
		{"zero hardware placeholder", net.HardwareAddr{0, 0, 0, 0, 0, 0}, lanLinkIdentity{}},
		{"group hardware address", net.HardwareAddr{3, 0, 0, 0, 0, 7}, lanLinkIdentity{}},
		{"local unicast hardware address", net.HardwareAddr{2, 0, 0, 0, 0, 7}, wantIdentity},
	} {
		t.Run(tt.name, func(t *testing.T) {
			link := testLink("device", index, "fixture-port", 0)
			link.Attrs().HardwareAddr = tt.mac
			got, numbered := confirmationLinkIdentity(link, addrs, nil)
			if wantNumbered := tt.want.Index != 0; numbered != wantNumbered || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("identity = %+v, numbered = %t; want %+v, %t", got, numbered, tt.want, wantNumbered)
			}
		})
	}
}
