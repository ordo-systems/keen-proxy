package dnsfront

import (
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestFakeIPDNSBindingRejectsStaleDeviceIndex(t *testing.T) {
	device, err := net.InterfaceByName("lo")
	require.NoError(t, err)
	cfg := Config{Listen: "0.0.0.0:0", IPv4Only: true, BindInterface: device.Name, BindInterfaceIndex: device.Index}
	current := New(cfg)
	if err := current.Start(); err != nil {
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			t.Skipf("requires Linux device binding: %v", err)
		}
		require.NoError(t, err)
	}
	t.Cleanup(func() { _ = current.Close() })
	cfg.BindInterfaceIndex++
	stale := New(cfg)
	t.Cleanup(func() { _ = stale.Close() })
	require.ErrorContains(t, stale.Start(), "changed since the LAN snapshot", "stale device unexpectedly bound DNS sockets")
}
