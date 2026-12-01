package compile

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"strconv"

	"github.com/ordo-systems/keen-proxy/internal/awg"
	"github.com/ordo-systems/keen-proxy/internal/links"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

// ErrSubscriptionProfile identifies a rejected downloaded profile without exposing its contents.
var ErrSubscriptionProfile = errors.New("unsupported or unsafe subscription proxy profile")

// connOut collects protocol objects and runtime dependencies for all connections.
type connOut struct {
	outbounds []obj
	endpoints []obj
	servers   []netip.Addr      // IPv4 server addresses excluded from LAN interception
	hosts     map[string]string // connection ID to server address or hostname for country lookup

	blockedDetour bool // a typed detour needs the shared block outbound
}

// connections assigns stable tags and collects server addresses for interception bypass.
func connections(c *model.Config) (connOut, error) {
	out := connOut{hosts: map[string]string{}}
	var disabled map[string]bool
	for i := range c.Connections {
		cn := &c.Connections[i]
		if cn.Disabled || c.FeedDisabled(cn.Subscription) {
			if disabled == nil {
				disabled = make(map[string]bool)
			}
			disabled[cn.ID] = true
		}
	}
	addServer := func(cn *model.Connection, host string) {
		if _, seen := out.hosts[cn.ID]; !seen && host != "" {
			out.hosts[cn.ID] = host
		}
		// The nested server is reached inside its carrier, not on the WAN, so it
		// never adds a destination exemption of its own. Host metadata is still
		// kept above for country lookup. A WARP-in-WARP peer may share the
		// carrier's public address: the carrier's own exemption already covers
		// that literal, so sharing adds no new exposure. An unrelated standalone
		// profile can still justify its independent exemption for the same IP.
		if cn.Detour != "" {
			return
		}
		if a, err := netip.ParseAddr(host); err == nil {
			a = a.Unmap()
			if a.Is4() {
				out.servers = append(out.servers, a)
			}
		}
	}
	// attachDetour binds a source to the exact carrier tag. A disabled carrier
	// blocks the edge instead of using the carrier's failover selector, so the
	// carrier's own fallback can never leak the nested dial onto the WAN.
	attachDetour := func(cn *model.Connection, o obj) {
		if cn.Detour == "" {
			return
		}
		tag := cn.Detour
		if disabled[tag] {
			tag = model.TargetBlock
			out.blockedDetour = true
		}
		o["detour"] = tag
	}
	addOutbound := func(cn *model.Connection, o obj) {
		o["tag"] = cn.ID
		attachDetour(cn, o)
		out.outbounds = append(out.outbounds, o)
		if host, ok := o["server"].(string); ok {
			addServer(cn, host)
		}
	}
	var usedTags map[string]bool
	for i := range c.Connections {
		cn := &c.Connections[i]
		if cn.Disabled || c.FeedDisabled(cn.Subscription) {
			continue
		}
		if cn.Subscription != "" {
			member, err := subscriptionMember(cn)
			if err != nil {
				return out, fmt.Errorf("connection %q: %w", cn.ID, err)
			}
			if usedTags == nil {
				usedTags = make(map[string]bool, len(c.Connections))
				for _, other := range c.Connections {
					usedTags[other.ID] = true
				}
			}
			baseTag := "keenproxy-subscription-egress-" + cn.ID
			tag := baseTag
			for i := 1; usedTags[tag]; i++ {
				tag = baseTag + "-" + strconv.Itoa(i)
			}
			usedTags[tag] = true
			member["tag"], member["detour"] = cn.ID, tag
			egress := obj{"type": "subscription-egress", "tag": tag}
			// sing-box does not apply socket options at the proxy when it uses a detour.
			for _, field := range [...]string{"connect_timeout", "tcp_fast_open", "tcp_multi_path", "udp_fragment", "domain_strategy"} {
				if value, ok := member[field]; ok {
					egress[field] = value
				}
			}
			out.outbounds = append(out.outbounds, member, egress)
			// Keep country lookup without letting feeds install LAN interception bypasses.
			if host, ok := member["server"].(string); ok && host != "" {
				out.hosts[cn.ID] = host
			}
			continue
		}
		switch cn.Type {
		case model.ConnWireGuard:
			ep := wireGuard(cn)
			attachDetour(cn, ep)
			out.endpoints = append(out.endpoints, ep)
			host, _, _ := net.SplitHostPort(cn.WireGuard.Peer.Endpoint)
			addServer(cn, host)
		case model.ConnAmneziaWG:
			e, err := awg.Parse(cn.AmneziaWG)
			if err != nil {
				return out, fmt.Errorf("connection %q: amneziawg: %w", cn.ID, err)
			}
			e["tag"] = cn.ID
			attachDetour(cn, e)
			out.endpoints = append(out.endpoints, e)
			for _, peer := range e["peers"].([]map[string]any) {
				addServer(cn, peer["address"].(string))
			}
		case model.ConnLink:
			o, err := links.Parse(cn.Link)
			if err != nil {
				return out, fmt.Errorf("connection %q: %w", cn.ID, err)
			}
			addOutbound(cn, o)
		case model.ConnSingBox:
			if cn.Outbound != nil {
				addOutbound(cn, maps.Clone(cn.Outbound))
			} else {
				e := maps.Clone(cn.Endpoint)
				e["tag"] = cn.ID
				out.endpoints = append(out.endpoints, e)
				peers, _ := e["peers"].([]any)
				for _, p := range peers {
					if pm, ok := p.(map[string]any); ok {
						if host, ok := pm["address"].(string); ok {
							addServer(cn, host)
						}
					}
				}
			}
		}
	}
	if out.blockedDetour {
		out.outbounds = append(out.outbounds, blockOutbound())
	}
	return out, nil
}

// subscriptionMember revalidates persisted feed profiles before giving them
// the compiler-owned detour. No endpoint or arbitrary sing-box type can opt in.
func subscriptionMember(cn *model.Connection) (obj, error) {
	switch cn.Type {
	case model.ConnLink:
		o, err := links.Parse(cn.Link)
		if err != nil {
			return nil, ErrSubscriptionProfile
		}
		switch o["type"] {
		case "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "socks", "trusttunnel":
			if subscription.ValidLinkOutbound(o) {
				return o, nil
			}
		}
	case model.ConnSingBox:
		if o, ok := subscription.SanitizeOutbound(cn.Outbound); ok {
			return o, nil
		}
	}
	return nil, ErrSubscriptionProfile
}

// wireGuard translates a validated tunnel into a sing-box userspace endpoint.
func wireGuard(cn *model.Connection) obj {
	wg := cn.WireGuard
	host, port, _ := net.SplitHostPort(wg.Peer.Endpoint)
	p, _ := strconv.Atoi(port)
	allowed := wg.Peer.AllowedIPs
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0", "::/0"}
	}
	peer := obj{"address": host, "port": p, "public_key": wg.Peer.PublicKey, "allowed_ips": allowed}
	if wg.Peer.PresharedKey != "" {
		peer["pre_shared_key"] = wg.Peer.PresharedKey
	}
	if wg.Peer.Keepalive > 0 {
		peer["persistent_keepalive_interval"] = wg.Peer.Keepalive
	}
	ep := obj{"type": "wireguard", "tag": cn.ID, "address": wg.Address, "private_key": wg.PrivateKey, "peers": []obj{peer}}
	if wg.MTU > 0 {
		ep["mtu"] = wg.MTU
	}
	return ep
}
