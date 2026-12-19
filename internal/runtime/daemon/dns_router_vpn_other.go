//go:build !linux

package daemon

import (
	"context"
	"net"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// DNSRouterVPN returns false on platforms without Linux topology evidence.
func DNSRouterVPN(string) bool { return false }

// VerifiedDNSRouterVPN returns false on platforms without Linux topology evidence.
func VerifiedDNSRouterVPN(string, model.LAN) bool { return false }

func knownNonDNSVPN(device string, _ model.LAN) bool {
	_, err := net.InterfaceByName(device)
	return err == nil
}

func dialDNSRouterVPN(_ context.Context, _, _, device string, _ model.LAN) (net.Conn, error) {
	return nil, unavailableDNSVPN(device)
}
