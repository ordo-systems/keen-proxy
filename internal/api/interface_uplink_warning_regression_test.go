package api

import (
	"maps"
	"net"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestInterfaceUplinkWarningProjection(t *testing.T) {
	links := []net.Interface{
		{Index: 1, Name: "wan-main"},
		{Index: 2, Name: "port-glue"},
		{Index: 3, Name: "port-leaf"},
		{Index: 4, Name: "wan-other"},
		{Index: 10, Name: "hub"},
		{Index: 11, Name: "z-firmware"},
		{Index: 12, Name: "m-route"},
		{Index: 13, Name: "a-firmware"},
		{Index: 14, Name: "rebased-index"},
		{Index: 15, Name: "route-leaf"},
		{Index: 16, Name: "solo-vpn"},
		{Index: 18, Name: "stale-master-port"},
	}
	topology := interfaceTopology{
		links: map[int]kernelInterface{
			1:  {name: "wan-main", aliases: []string{"wan-alt", "wan-alt-later"}},
			2:  {name: "port-glue", master: 1},
			3:  {name: "port-leaf", master: 2},
			4:  {name: "wan-other", aliases: []string{"backup-new", "backup-old", "not-selected"}},
			10: {name: "hub"},
			11: {name: "z-firmware", master: 10},
			12: {name: "m-route", master: 10},
			13: {name: "a-firmware", master: 10},
			14: {name: "old-port", master: 10, aliases: []string{"rebased-alt"}},
			15: {name: "route-leaf", master: 10},
			16: {name: "solo-vpn", kind: "wireguard"},
			18: {name: "stale-master-port", master: 14},
		},
		defaults: map[int]bool{2: true, 11: true, 12: true, 14: true, 16: true, 18: true},
	}
	lan := model.LAN{
		WAN:            "wan-main",
		AdditionalWANs: []string{"wan-alt-later", "backup-old", "wan-alt", "backup-new", "rebased-alt"},
	}
	detected := map[string]string{
		"port-glue":  "firmware reason for manual port",
		"z-firmware": "z uplink evidence",
		"a-firmware": "a uplink evidence",
	}
	originalDetected := maps.Clone(detected)
	warnings, manual, aliases := interfaceUplinkWarnings(links, topology, lan, detected)

	const manualFamily = `shares a master or port with "wan-main": configured WAN interface`
	const firmwareFamily = `shares a master or port with "a-firmware": a uplink evidence`
	wantManual := map[string]string{
		"wan-main":  "configured WAN interface",
		"port-glue": manualFamily,
		"port-leaf": manualFamily,
		"wan-other": `matches configured WAN alternative name "backup-old"`,
	}
	wantWarnings := map[string]string{
		"wan-main":   "configured WAN interface",
		"port-glue":  manualFamily,
		"port-leaf":  manualFamily,
		"wan-other":  `matches configured WAN alternative name "backup-old"`,
		"a-firmware": "a uplink evidence",
		"z-firmware": "z uplink evidence",
		"hub":        firmwareFamily,
		"m-route":    "carries a default route",
		"route-leaf": firmwareFamily,
	}
	wantAliases := map[string]bool{"wan-alt": true, "wan-alt-later": true, "backup-old": true, "backup-new": true}
	if !maps.Equal(warnings, wantWarnings) {
		t.Errorf("warnings = %v, want %v", warnings, wantWarnings)
	}
	if !maps.Equal(manual, wantManual) {
		t.Errorf("manual WAN warnings = %v, want %v", manual, wantManual)
	}
	if !maps.Equal(aliases, wantAliases) {
		t.Errorf("WAN aliases = %v, want %v", aliases, wantAliases)
	}
	// Clearing the caller's warning snapshot must not affect firmware input
	// or the separate manual exclusions that govern DNS tunnel eligibility.
	clear(warnings)
	if !maps.Equal(detected, originalDetected) || !maps.Equal(manual, wantManual) {
		t.Errorf("clearing warnings changed firmware input or manual exclusions: detected=%v manual=%v", detected, manual)
	}
}
