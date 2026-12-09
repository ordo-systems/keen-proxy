package dnsfront

import (
	"errors"
	"net"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFakeIPDNSBindingRejectsStaleDeviceIndex(t *testing.T) {
	device, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Listen: "0.0.0.0:0", IPv4Only: true, BindInterface: device.Name, BindInterfaceIndex: device.Index}
	current := New(cfg)
	if err := current.Start(); err != nil {
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			t.Skipf("requires Linux device binding: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = current.Close() })
	cfg.BindInterfaceIndex++
	stale := New(cfg)
	t.Cleanup(func() { _ = stale.Close() })
	if err := stale.Start(); err == nil || !strings.Contains(err.Error(), "changed since the LAN snapshot") {
		t.Fatalf("stale device unexpectedly bound DNS sockets: %v", err)
	}
}
