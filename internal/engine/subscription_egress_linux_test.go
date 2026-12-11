//go:build linux && keenproxy_netns

package engine

import (
	"errors"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/publicip"
)

// TestSubscriptionEgressLinuxSocketBinding verifies that the shared Linux
// route and socket binding guard constrains a real socket to the approved WAN
// interface and rejects router-owned and on-link IPv6 addresses.
func TestSubscriptionEgressLinuxSocketBinding(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ip    string
		lan   []string
		allow bool
	}{
		{name: "router WAN IPv4", ip: "192.0.2.2"},
		{name: "on-link IPv4", ip: "192.0.2.10"},
		{name: "routed through LAN", ip: "203.0.113.2", lan: []string{"srswan"}},
		{name: "routed through WAN", ip: "203.0.113.2", allow: true},
		{name: "router IPv6", ip: "2001:db8:1::2"},
		{name: "LAN on-link IPv6", ip: "2001:db8:1::10"},
		{name: "IPv6 routed through WAN", ip: "2001:db8:2::2", allow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, err := publicip.EgressDevice(t.Context(), netip.MustParseAddr(tc.ip), tc.lan)
			if tc.allow && (err != nil || device == "") {
				t.Fatalf("EgressDevice(%s) = %q, %v; want allowed", tc.ip, device, err)
			}
			if !tc.allow && !errors.Is(err, publicip.ErrEgressNotAllowed) {
				t.Fatalf("EgressDevice(%s) = %q, %v; want ErrEgressNotAllowed", tc.ip, device, err)
			}
		})
	}

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "subscription-egress-udp")
	defer file.Close()
	raw, err := file.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := publicip.BindEgress(t.Context(), netip.MustParseAddr("203.0.113.2"), []string{"srslan"}, raw); err != nil {
		t.Fatalf("BindEgress UDP: %v", err)
	}
	if err := publicip.VerifySocketDevice(raw, "srswan"); err != nil {
		t.Fatalf("VerifySocketDevice(srswan): %v", err)
	}
	if err := publicip.VerifySocketDevice(raw, "srslan"); !errors.Is(err, publicip.ErrEgressNotAllowed) {
		t.Fatalf("VerifySocketDevice(srslan): got %v, want ErrEgressNotAllowed", err)
	}
	var _ syscall.RawConn = raw
}
