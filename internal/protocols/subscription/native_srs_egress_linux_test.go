//go:build keenproxy_netns

package subscription

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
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
			_, err := nativeSRSEgressDevice(t.Context(), tc.address, tc.lan)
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
	if _, err := nativeSRSEgressDevice(t.Context(), "203.0.113.2:443", nil); err != nil {
		t.Fatalf("gatewayless default route: %v", err)
	}
	if _, err := nativeSRSEgressDevice(t.Context(), "198.51.100.2:443", nil); !errors.Is(err, errFeedDestination) {
		t.Fatalf("explicit on-link route: %v", err)
	}

	// Policy routing can send TCP through a different interface than an
	// address-only lookup. Verify the real socket is constrained before connect.
	for _, args := range [][]string{
		{"link", "add", "srslan", "type", "dummy"},
		{"addr", "add", "198.18.0.2/24", "dev", "srslan"},
		{"link", "set", "srslan", "up"},
		{"route", "add", "default", "via", "198.18.0.1", "dev", "srslan", "table", "101"},
		{"rule", "add", "pref", "100", "ipproto", "tcp", "dport", "443", "table", "101"},
	} {
		if out, err := exec.CommandContext(t.Context(), "ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("install policy fixture: %v: %s", err, out)
		}
	}
	out, err := exec.CommandContext(t.Context(), "ip", "route", "get", "203.0.113.2", "ipproto", "tcp", "dport", "443").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "dev srslan ") {
		t.Fatalf("unbound TCP route is not the LAN fixture: %v: %s", err, out)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "egress-fixture")
	defer file.Close()
	raw, err := file.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := bindNativeSRSEgress(t.Context(), "203.0.113.2:443", []string{"srslan"}, raw); err != nil {
		t.Fatal(err)
	}
	device, err := unix.GetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	if err != nil || device != "srswan" {
		t.Fatalf("TCP socket is not confined to the WAN fixture: %q, %v", device, err)
	}
}
