package netfilter

import (
	"maps"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
)

func TestProtectLinkFamiliesKeepsExplicitReasons(t *testing.T) {
	links := []netlink.Link{
		testLink("device", 8, "backup", 11),
		testLink("device", 5, "sibling", 11),
		testLink("bridge", 11, "master", 0),
		testLink("device", 2, "provider", 11),
		&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Index: 12, Name: "lan-vlan", ParentIndex: 2}, VlanId: 20},
	}
	want := map[int]string{
		2:  "configured WAN",
		8:  "firmware provider role",
		5:  `shares a master or port with "provider": configured WAN`,
		11: `shares a master or port with "provider": configured WAN`,
	}
	check := func(t *testing.T) {
		t.Helper()
		protected := map[int]string{8: "firmware provider role", 2: "configured WAN"}
		protectLinkFamilies(links, protected)
		if !maps.Equal(protected, want) {
			t.Fatalf("protected family = %v, want %v", protected, want)
		}
	}
	t.Run("original dump", check)
	slices.Reverse(links)
	t.Run("reordered dump", check)
}
