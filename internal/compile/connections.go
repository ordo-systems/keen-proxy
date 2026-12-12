package compile

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"strconv"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/awg"
	"github.com/ordo-systems/keen-proxy/internal/links"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

// ErrSubscriptionProfile identifies a rejected downloaded profile without exposing its contents.
var ErrSubscriptionProfile = errors.New("unsupported or unsafe subscription proxy profile")

// LinkQueryError reports a link whose query no longer parses. Such a link is
// kept in the configuration for correction but never activated. The message
// omits parser details because the rejected pair can carry credentials.
type LinkQueryError struct{ Connection string }

func (e *LinkQueryError) Error() string {
	return fmt.Sprintf("connection %q: %s", e.Connection, model.MalformedLinkQueryReason)
}

func (e *LinkQueryError) Unwrap() error { return links.ErrMalformedQuery }

// linkTLSError reports a saved link that requires TLS but explicitly disables
// it. It identifies the connection without exposing the link or credentials.
type linkTLSError struct {
	connection string
	feedMember bool
}

func (e *linkTLSError) Error() string {
	repair := "correct or disable the link and apply"
	if e.feedMember {
		repair = "refresh the subscription or disable it and apply"
	}
	return fmt.Sprintf("connection %q: %v; %s", e.connection, links.ErrLegacyTLSDisabled, repair)
}

// WireGuardError reports an enabled WireGuard connection with peer settings
// the engine cannot use. Earlier releases saved such values, so the
// configuration still loads, but the connection is never activated. Problems
// name fields and constraints only, never keys or addresses.
type WireGuardError struct {
	Connection string
	Problems   []string
}

func (e *WireGuardError) Error() string {
	return fmt.Sprintf("connection %q: wireguard %s; correct the connection and apply", e.Connection, strings.Join(e.Problems, "; "))
}

// RejectedSavedConnection returns the safe error for a saved connection that
// loads but must not activate until corrected, or nil. Startup treats it as
// management-only, and Apply rejects it without a rollback.
func RejectedSavedConnection(err error) error {
	if linkQuery := (*LinkQueryError)(nil); errors.As(err, &linkQuery) {
		return linkQuery
	}
	if linkTLS := (*linkTLSError)(nil); errors.As(err, &linkTLS) {
		return linkTLS
	}
	if wireGuard := (*WireGuardError)(nil); errors.As(err, &wireGuard) {
		return wireGuard
	}
	return nil
}

// connOut collects protocol objects and runtime dependencies for all connections.
type connOut struct {
	outbounds []obj
	endpoints []obj
	servers   []netip.Addr      // IPv4 server addresses excluded from LAN interception
	hosts     map[string]string // connection ID to server address or hostname for country lookup

	blockedDetour           bool // a typed detour needs the shared block outbound
	blockedRouterTransports bool
}

// connections assigns stable tags and collects server addresses for interception bypass.
func connections(c *model.Config) (connOut, error) {
	return connectionGraph(c, false)
}

func connectionGraph(c *model.Config, validateTransport bool) (connOut, error) {
	out := connOut{hosts: map[string]string{}}
	var disabled map[string]bool
	var routerInterfaces map[string]string
	for i := range c.Connections {
		cn := &c.Connections[i]
		if cn.Disabled || c.FeedDisabled(cn.Subscription) {
			if disabled == nil {
				disabled = make(map[string]bool)
			}
			disabled[cn.ID] = true
		}
		if iface := cn.RouterCarrierInterface(); iface != "" {
			if routerInterfaces == nil {
				routerInterfaces = make(map[string]string)
			}
			routerInterfaces[cn.ID] = iface
		}
	}
	addServer := func(cn *model.Connection, host string, exemptLAN bool) {
		if _, seen := out.hosts[cn.ID]; !seen && host != "" {
			out.hosts[cn.ID] = host
		}
		// The nested server is reached inside its carrier, not on the WAN, so it
		// never adds a destination exemption of its own. Host metadata is still
		// kept above for country lookup. A WARP-in-WARP peer may share the
		// carrier's public address: the carrier's own exemption already covers
		// that literal, so sharing adds no new exposure. An unrelated standalone
		// profile can still justify its independent exemption for the same IP.
		if !exemptLAN || cn.Detour != "" {
			return
		}
		if a, err := netip.ParseAddr(host); err == nil {
			a = a.Unmap()
			if a.Is4() {
				out.servers = append(out.servers, a)
			}
		}
	}
	// addConnection takes ownership of o. Native carriers own the dial;
	// router carriers only pin the source socket. A disabled router carrier
	// replaces the source transport with a block at its original tag.
	addConnection := func(cn *model.Connection, o obj, endpoint bool) {
		if tag := cn.Detour; tag != "" {
			if iface := routerInterfaces[tag]; iface != "" {
				if disabled[tag] && !validateTransport {
					out.blockedRouterTransports = true
					clear(o)
					o["type"] = "block"
					endpoint = false
				} else {
					o["bind_interface"] = iface
				}
			} else {
				if disabled[tag] {
					tag = model.TargetBlock
					out.blockedDetour = true
				}
				o["detour"] = tag
			}
		}
		o["tag"] = cn.ID
		if endpoint {
			out.endpoints = append(out.endpoints, o)
		} else {
			out.outbounds = append(out.outbounds, o)
		}
	}
	addOutbound := func(cn *model.Connection, o obj) {
		// Collect metadata before a disabled carrier can replace the object.
		if host, ok := o["server"].(string); ok {
			// A LAN application may connect to the same SOCKS server using
			// its own routing rule. The router's dial does not enter via LAN.
			addServer(cn, host, o["type"] != "socks")
		}
		addConnection(cn, o, false)
	}
	var usedTags map[string]bool
	for i := range c.Connections {
		cn := &c.Connections[i]
		if cn.Disabled || c.FeedDisabled(cn.Subscription) {
			continue
		}
		if cn.Subscription != "" {
			member, err := subscriptionMember(cn)
			if errors.Is(err, links.ErrLegacyTLSDisabled) {
				return out, &linkTLSError{connection: cn.ID, feedMember: true}
			}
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
			if lan := c.LAN.IngressInterfaces(); len(lan) > 0 {
				egress["lan_interfaces"] = lan
			}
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
			if problems := model.WireGuardProblems(cn.WireGuard); len(problems) > 0 {
				return out, &WireGuardError{Connection: cn.ID, Problems: problems}
			}
			ep, host, err := wireGuard(cn)
			if err != nil {
				return out, fmt.Errorf("connection %q: wireguard: %w", cn.ID, err)
			}
			addServer(cn, host, true)
			addConnection(cn, ep, true)
		case model.ConnAmneziaWG:
			e, err := awg.Parse(cn.AmneziaWG)
			if err != nil {
				return out, fmt.Errorf("connection %q: amneziawg: %w", cn.ID, err)
			}
			for _, peer := range e["peers"].([]map[string]any) {
				addServer(cn, peer["address"].(string), true)
			}
			addConnection(cn, e, true)
		case model.ConnLink:
			o, err := links.Parse(cn.Link)
			if errors.Is(err, links.ErrMalformedQuery) {
				return out, &LinkQueryError{Connection: cn.ID}
			}
			if errors.Is(err, links.ErrLegacyTLSDisabled) {
				return out, &linkTLSError{connection: cn.ID}
			}
			if err != nil {
				return out, fmt.Errorf("connection %q: %w", cn.ID, err)
			}
			addOutbound(cn, o)
		case model.ConnSingBox:
			if cn.Outbound != nil {
				addOutbound(cn, maps.Clone(cn.Outbound))
			} else {
				e := maps.Clone(cn.Endpoint)
				addConnection(cn, e, true)
				peers, _ := e["peers"].([]any)
				for _, p := range peers {
					if pm, ok := p.(map[string]any); ok {
						if host, ok := pm["address"].(string); ok {
							addServer(cn, host, true)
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
		if errors.Is(err, links.ErrLegacyTLSDisabled) {
			return nil, err
		}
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

// wireGuard translates a checked tunnel into a sing-box userspace endpoint
// and returns the peer host. A bad endpoint is an error, never port 0.
func wireGuard(cn *model.Connection) (obj, string, error) {
	wg := cn.WireGuard
	host, p, err := model.ParseHostPort(wg.Peer.Endpoint)
	if err != nil {
		return nil, "", fmt.Errorf("peer.endpoint: %w", err)
	}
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
	ep := obj{"type": "wireguard", "address": wg.Address, "private_key": wg.PrivateKey, "peers": []obj{peer}}
	if wg.MTU > 0 {
		ep["mtu"] = wg.MTU
	}
	return ep, host, nil
}
