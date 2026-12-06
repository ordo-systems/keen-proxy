//go:build keenproxy_netns

package subscription

import (
	"errors"
	"os/exec"
	"testing"
)

// The integration runner installs these routes on a dummy device in its own
// namespace. This checks only kernel route admission and opens no connections.
func TestNativeSRSEgressRoutes(t *testing.T) {
	for _, tc := range []struct {
		name, address string
		lan           []string
		allow         bool
	}{
		{name: "router address", address: "192.0.2.2:443"},
		{name: "on-link host", address: "192.0.2.10:443"},
		{name: "routed through LAN", address: "203.0.113.2:443", lan: []string{"srswan"}},
		{name: "routed through WAN", address: "203.0.113.2:443", allow: true},
		{name: "IPv6 router address", address: "[2001:db8:1::2]:443"},
		{name: "IPv6 on-link host", address: "[2001:db8:1::10]:443"},
		{name: "IPv6 routed through WAN", address: "[2001:db8:2::2]:443", allow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkNativeSRSEgress(t.Context(), tc.address, tc.lan)
			if tc.allow && err != nil || !tc.allow && !errors.Is(err, errFeedDestination) {
				t.Fatalf("route admission: allow = %v, error = %v", tc.allow, err)
			}
		})
	}

	// A modem may use a device default with no gateway; an explicit
	// on-link route through the same device is still not an internet route.
	for _, args := range [][]string{
		{"route", "replace", "default", "dev", "srswan"},
		{"route", "add", "198.51.100.0/24", "dev", "srswan"},
	} {
		if out, err := exec.CommandContext(t.Context(), "ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("install fixture route: %v: %s", err, out)
		}
	}
	if err := checkNativeSRSEgress(t.Context(), "203.0.113.2:443", nil); err != nil {
		t.Fatalf("gatewayless default route: %v", err)
	}
	if err := checkNativeSRSEgress(t.Context(), "198.51.100.2:443", nil); !errors.Is(err, errFeedDestination) {
		t.Fatalf("explicit on-link route: %v", err)
	}
}
