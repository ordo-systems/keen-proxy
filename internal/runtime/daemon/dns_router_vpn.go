package daemon

import (
	"context"
	"fmt"
	"maps"
	"net"
	"slices"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// ValidateDNSRouterVPN checks enabled router-interface members against current topology.
// A nil lookup uses kernel evidence; the offline demo supplies synthetic evidence.
func ValidateDNSRouterVPN(cfg *model.Config, lookup func(string) bool) error {
	if lookup == nil {
		lookup = func(device string) bool { return VerifiedDNSRouterVPN(device, cfg.LAN) }
	}
	for _, device := range dnsRouterVPNs(cfg, cfg.DNS) {
		if !lookup(device) {
			return fmt.Errorf("dns.connection: interface %q is not a verified outbound VPN", device)
		}
	}
	return nil
}

// validateSavedDNSRouterVPN rejects a positively ineligible link at startup,
// but keeps DNS interception active if a tunnel or its routes are not up yet.
func validateSavedDNSRouterVPN(cfg *model.Config) error {
	for _, device := range dnsRouterVPNs(cfg, cfg.DNS) {
		if knownNonDNSVPN(device, cfg.LAN) {
			return unavailableDNSVPN(device)
		}
	}
	return nil
}

// dnsRouterVPNs records which selected members may use the dedicated socket
// path. Ordinary client traffic still uses the original sing-box outbound.
func dnsRouterVPNs(cfg *model.Config, dns model.DNS) map[string]string {
	if cfg == nil || dns.Route != "connection" {
		return nil
	}
	var devices map[string]string
	for _, id := range cfg.Chain(dns.Connection) {
		profile := findDNSProfile(cfg, id)
		if profile == nil || profile.Disabled {
			continue
		}
		if device := profile.RouterCarrierInterface(); device != "" {
			if devices == nil {
				devices = make(map[string]string)
			}
			devices[id] = device
		}
	}
	return devices
}

// The dialer retains the WAN exclusions from the listener's configuration.
func dnsRouterVPNPolicyChanged(prev, next *model.Config) bool {
	before, after := dnsRouterVPNs(prev, prev.DNS), dnsRouterVPNs(next, next.DNS)
	return !maps.Equal(before, after) ||
		len(after) != 0 && !slices.Equal(prev.LAN.WANInterfaces(), next.LAN.WANInterfaces())
}

func unavailableDNSVPN(device string) error {
	return fmt.Errorf("DNS interface %q is not a verified outbound VPN", device)
}

func denyDNSDirect(context.Context, string, string, string) (net.Conn, error) {
	return nil, fmt.Errorf("DNS: direct in connection chain, use an explicit fallback")
}

// A manual WAN exclusion also applies to the canonical name of that link.
func dnsVPNExcluded(lan model.LAN, name string, aliases []string) bool {
	return name == lan.Interface || slices.Contains(lan.AdditionalInterfaces, name) ||
		lan.IsWAN(name) || slices.ContainsFunc(aliases, lan.IsWAN)
}

// dnsVPNDialer denies invalid saved configurations too, without preventing
// interception startup when a formerly working tunnel is temporarily absent.
func dnsVPNDialer(routes *model.Config, dns model.DNS) dnsDirectDial {
	devices := dnsRouterVPNs(routes, dns)
	if len(devices) == 0 {
		return denyDNSDirect
	}
	return func(ctx context.Context, network, address, tag string) (net.Conn, error) {
		device := devices[tag]
		if device == "" {
			return denyDNSDirect(ctx, network, address, tag)
		}
		lan := routes.LAN
		if dnsVPNExcluded(lan, device, nil) {
			return nil, unavailableDNSVPN(device)
		}
		return dialDNSRouterVPN(ctx, network, address, device, lan)
	}
}
