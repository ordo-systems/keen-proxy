//go:build !linux

package daemon

import (
	"context"
	"net"
)

// DNSRouterVPN returns false on platforms without Linux topology evidence.
func DNSRouterVPN(string) bool { return false }

func knownNonDNSVPN(device string) bool {
	_, err := net.InterfaceByName(device)
	return err == nil
}

func dialDNSRouterVPN(_ context.Context, _, _, device string) (net.Conn, error) {
	return nil, unavailableDNSVPN(device)
}
