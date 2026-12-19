package model

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	N "github.com/sagernet/sing/common/network"
)

// validateDetourReference reports the first violation of the typed carrier contract.
func validateDetourReference(where string, cn, carrier *Connection, routerCarrier bool, add func(string, ...any)) {
	switch {
	case cn.Detour == "":
	case cn.Detour == cn.ID:
		add("%s: detour: cannot target the connection itself", where)
	case cn.Detour == TargetDirect || cn.Detour == TargetBlock:
		add("%s: detour: cannot target %q; use a standalone WireGuard, AmneziaWG, or router-interface connection", where, cn.Detour)
	case carrier == nil:
		add("%s: detour: unknown connection %q", where, cn.Detour)
	case carrier.Subscription != "":
		add("%s: detour: %q must be a standalone WireGuard or AmneziaWG connection or a standalone router-interface connection", where, cn.Detour)
	case carrier.Detour != "":
		// One typed edge per path. Checked even while the carrier is
		// disabled, so enabling it cannot silently create A via B via C.
		add("%s: detour: %q must not have a detour of its own; only one typed detour per path is supported", where, cn.Detour)
	case carrier.Type != ConnWireGuard && carrier.Type != ConnAmneziaWG && !routerCarrier:
		add("%s: detour: %q must be a standalone WireGuard or AmneziaWG connection or a standalone router-interface connection", where, cn.Detour)
	}
}

// detourSourceKinds is the accepted source whitelist: native WireGuard and
// native AmneziaWG pairs with either native carrier, while VLESS keeps the
// original link/raw restriction set.
const detourSourceKinds = "only standalone WireGuard, AmneziaWG, VLESS links or raw VLESS outbounds are supported"

// validateDetourSource checks that the peer dial stays on the selected carrier.
// The core permits a fixed AmneziaWG ListenPort with interface binding, but
// rejects it when a native carrier owns the dial.
func validateDetourSource(cn *Connection, outbound map[string]any, awgEndpoint map[string]any, routerCarrier bool, add func(string, ...any)) {
	where := fmt.Sprintf("connection %q", cn.ID)
	if cn.Subscription != "" {
		add("%s: detour: %s", where, detourSourceKindMessage(routerCarrier))
		return
	}
	switch cn.Type {
	case ConnWireGuard:
		if wg := cn.WireGuard; wg != nil && !validDetourWGEndpoint(wg.Peer.Endpoint, routerCarrier) {
			add("%s: detour: WireGuard peer Endpoint must be %s with a port from 1 to 65535", where, detourPeerLiteral(routerCarrier))
		}
	case ConnAmneziaWG:
		validateDetourSourceAWG(where, awgEndpoint, routerCarrier, add)
	case ConnLink:
		if outbound == nil {
			// The parser rejected the link. Detour fields are checked again
			// once it is corrected; compilation cannot activate it before then.
			return
		}
		fallthrough
	case ConnSingBox:
		validateDetourSourceOutbound(where, outbound, routerCarrier, add)
	default:
		add("%s: detour: %s", where, detourSourceKindMessage(routerCarrier))
	}
}

func detourSourceKindMessage(routerCarrier bool) string {
	if routerCarrier {
		return "use a standalone WireGuard or AmneziaWG connection, or a supported client link or outbound"
	}
	return detourSourceKinds
}

func detourPeerLiteral(routerCarrier bool) string {
	if routerCarrier {
		return "a non-virtual IP literal"
	}
	return "an IP literal"
}

// validateDetourSourceAWG checks the dial address and ownership of the listen socket.
func validateDetourSourceAWG(where string, endpoint map[string]any, routerCarrier bool, add func(string, ...any)) {
	peer := awgPeer(endpoint)
	if peer == nil {
		return // the profile parser already reported the failure
	}
	if !detourIP(peer["address"], routerCarrier) {
		add("%s: detour: AmneziaWG peer Endpoint must be %s", where, detourPeerLiteral(routerCarrier))
	}
	if port, _ := endpoint["listen_port"].(uint64); !routerCarrier && port != 0 {
		add("%s: detour: AmneziaWG ListenPort must be zero for a detoured tunnel", where)
	}
}

// validateDetourSourceOutbound applies the carrier's protocol and dial rules before shared TLS checks.
func validateDetourSourceOutbound(where string, outbound map[string]any, routerCarrier bool, add func(string, ...any)) {
	allowed := []string{"vless"}
	validateDial := validateDetourOutbound
	if routerCarrier {
		allowed = []string{"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "socks", "trusttunnel"}
		validateDial = validateRouterCarrierOutbound
	}
	kind, _ := outbound["type"].(string)
	if !slices.Contains(allowed, kind) {
		add("%s: detour: %s", where, detourSourceKindMessage(routerCarrier))
		return
	}
	validateDial(where, outbound, add)
	validateDetourTLS(where, outbound["tls"], add)
}

// validateDetourCarrier requires literal peers on native carriers; a router
// interface carrier has no peer of its own.
func validateDetourCarrier(cn *Connection, awgEndpoint map[string]any, add func(string, ...any)) {
	where := fmt.Sprintf("connection %q", cn.ID)
	switch cn.Type {
	case ConnWireGuard:
		if cn.WireGuard != nil && !validDetourWGEndpoint(cn.WireGuard.Peer.Endpoint, false) {
			add("%s: detour: carrier peer Endpoint must be an IP literal with a port from 1 to 65535", where)
		}
	case ConnAmneziaWG:
		if peer := awgPeer(awgEndpoint); peer != nil && !detourIP(peer["address"], false) {
			add("%s: detour: carrier peer Endpoint must be an IP literal", where)
		}
	}
}

// awgPeer returns the single parsed AmneziaWG peer, or nil when parsing failed.
func awgPeer(endpoint map[string]any) map[string]any {
	peers, _ := endpoint["peers"].([]map[string]any)
	if len(peers) == 0 {
		return nil
	}
	return peers[0]
}

func validDetourWGEndpoint(endpoint string, routerCarrier bool) bool {
	peer, err := netip.ParseAddrPort(endpoint)
	return err == nil && peer.Port() != 0 && validDetourAddr(peer.Addr(), routerCarrier)
}

func detourIP(host any, routerCarrier bool) bool {
	s, _ := host.(string)
	addr, _ := netip.ParseAddr(s)
	return validDetourAddr(addr, routerCarrier)
}

func validDetourAddr(addr netip.Addr, routerCarrier bool) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	if routerCarrier {
		// The pinned sing control code skips bind_interface on virtual
		// addresses. Do not let a literal use that unbound path.
		addr = addr.Unmap()
		return !addr.IsUnspecified() && !N.IsVirtual(addr)
	}
	return true
}

func validateDetourOutbound(where string, outbound map[string]any, add func(string, ...any)) {
	if !detourIP(outbound["server"], false) {
		add("%s: detour: VLESS server must be an IP literal", where)
	}
	// Only VLESS protocol fields apply when a native carrier owns the dial, not
	// socket or DNS options. Keep raw detour settings untouched unless opting in.
	for field := range outbound {
		switch field {
		case "type", "server", "server_port", "uuid", "flow", "encryption",
			"network", "packet_encoding", "multiplex", "tls", "transport":
		default:
			if strings.EqualFold(field, "detour") {
				add("%s: detour: conflicts with outbound.detour", where)
			} else {
				add("%s: detour: outbound field %q is not supported", where, field)
			}
		}
	}
}

func validateRouterCarrierOutbound(where string, outbound map[string]any, add func(string, ...any)) {
	if !detourIP(outbound["server"], true) {
		add("%s: detour: server must be a non-virtual IP literal", where)
	}
	if outbound["type"] == "socks" && !routerCarrierSOCKS(outbound) {
		add("%s: detour: SOCKS5 requires udp_over_tcp with a router interface carrier", where)
	}
	for field := range outbound {
		// The core folds JSON field names. Disallow aliases that could change
		// the validated server or sneak in a conflicting dialer option.
		if strings.Trim(field, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" {
			add("%s: detour: outbound field %q must use its canonical name", where, field)
			continue
		}
		switch field {
		case "detour":
			add("%s: detour: conflicts with outbound.detour", where)
		case "bind_interface", "inet4_bind_address", "inet6_bind_address",
			"protect_path", "routing_mark", "netns", "tcp_multi_path",
			"domain_resolver", "domain_strategy", "network_strategy", "network_type",
			"fallback_network_type", "fallback_delay",
			"realm", "plugin", "plugin_opts":
			add("%s: detour: outbound field %q is not supported with a router interface carrier", where, field)
		}
	}
}

// SOCKS4 cannot open a UDP relay. SOCKS5 must use UoT so it cannot dial a
// server-selected relay address where the core could skip the interface bind.
// The network field is only advertised capability; a detour can still dial UDP.
func routerCarrierSOCKS(outbound map[string]any) bool {
	if version := outbound["version"]; version == "4" || version == "4a" {
		return true
	}
	switch uot := outbound["udp_over_tcp"].(type) {
	case bool:
		return uot
	case map[string]any:
		if uot["enabled"] != true {
			return false
		}
		for field := range uot {
			if field != "enabled" && strings.EqualFold(field, "enabled") {
				return false
			}
		}
		return true
	}
	return false
}

func validateDetourTLS(where string, value any, add func(string, ...any)) {
	tls, ok := value.(map[string]any)
	if !ok && value != nil {
		add("%s: detour: outbound.tls must be an object", where)
	}
	for field, value := range tls {
		switch {
		case strings.EqualFold(field, "ech") && detourECHEnabled(value):
			// ECH without a static configuration performs a separate DNS lookup.
			add("%s: detour: enabled outbound.tls.ech is not supported", where)
		case strings.EqualFold(field, "spoof"), strings.EqualFold(field, "spoof_method"),
			strings.EqualFold(field, "kernel_tx"), strings.EqualFold(field, "kernel_rx"):
			add("%s: detour: outbound.tls.%s is not supported", where, field)
		case strings.EqualFold(field, "engine") && !slices.Contains([]any{nil, "", "go"}, value):
			add("%s: detour: outbound.tls.engine must use Go TLS", where)
		}
	}
}

func detourECHEnabled(value any) bool {
	ech, ok := value.(map[string]any)
	if !ok {
		return value != nil
	}
	for field, value := range ech {
		if strings.EqualFold(field, "enabled") && value != nil && value != false {
			return true
		}
	}
	return false
}
