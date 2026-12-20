package compile

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"strconv"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/awg"
	"github.com/ordo-systems/keen-proxy/internal/protocols/links"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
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

// connectionCompiler holds the carrier index and ordered output for a single
// compile. The index covers later and disabled carriers as well as active ones.
type connectionCompiler struct {
	connOut
	disabled          map[string]bool
	routerInterfaces  map[string]string
	validateTransport bool
	usedTags          map[string]bool // initialized only when emitting subscription egress
}

func connectionGraph(c *model.Config, validateTransport bool) (connOut, error) {
	g := connectionCompiler{
		connOut:           connOut{hosts: map[string]string{}},
		disabled:          make(map[string]bool),
		routerInterfaces:  make(map[string]string),
		validateTransport: validateTransport,
	}
	g.indexCarriers(c)
	for i := range c.Connections {
		cn := &c.Connections[i]
		if inactiveConnection(c, cn) {
			continue
		}
		if cn.Subscription != "" {
			if err := g.addSubscription(c, cn); err != nil {
				return g.connOut, err
			}
			continue
		}
		if err := g.addStandalone(cn); err != nil {
			return g.connOut, err
		}
	}
	if g.blockedDetour {
		g.outbounds = append(g.outbounds, blockOutbound())
	}
	return g.connOut, nil
}

func inactiveConnection(c *model.Config, cn *model.Connection) bool {
	return cn.Disabled || c.FeedDisabled(cn.Subscription)
}

func (g *connectionCompiler) indexCarriers(c *model.Config) {
	for i := range c.Connections {
		cn := &c.Connections[i]
		if inactiveConnection(c, cn) {
			g.disabled[cn.ID] = true
		}
		if iface := cn.RouterCarrierInterface(); iface != "" {
			g.routerInterfaces[cn.ID] = iface
		}
	}
}

func (g *connectionCompiler) addServer(cn *model.Connection, host string, exemptLAN bool) {
	if host == "" {
		return
	}
	if g.hosts[cn.ID] == "" {
		g.hosts[cn.ID] = host
	}
	// A nested server is reached inside its carrier, not on the WAN. Keep
	// country lookup metadata from its first peer without opening a LAN bypass.
	if exemptLAN && cn.Detour == "" {
		addr, _ := netip.ParseAddr(host)
		addr = addr.Unmap()
		if addr.Is4() {
			g.servers = append(g.servers, addr)
		}
	}
}

// addTransport takes ownership of o. Native carriers own the dial; router
// carriers only pin the source socket. At runtime a disabled router carrier
// replaces the source transport with a block at its original tag.
func (g *connectionCompiler) addTransport(cn *model.Connection, o obj, endpoint bool) {
	if tag := cn.Detour; tag != "" {
		if iface := g.routerInterfaces[tag]; iface != "" {
			if g.disabled[tag] && !g.validateTransport {
				g.blockedRouterTransports = true
				clear(o)
				o["type"] = "block"
				endpoint = false
			} else {
				o["bind_interface"] = iface
			}
		} else {
			if g.disabled[tag] {
				tag = model.TargetBlock
				g.blockedDetour = true
			}
			o["detour"] = tag
		}
	}
	o["tag"] = cn.ID
	if endpoint {
		g.endpoints = append(g.endpoints, o)
	} else {
		g.outbounds = append(g.outbounds, o)
	}
}

func (g *connectionCompiler) addOutbound(cn *model.Connection, o obj) {
	// Collect metadata before a disabled carrier can replace the object. A
	// LAN application using the same SOCKS server still needs its own route.
	host, _ := o["server"].(string)
	g.addServer(cn, host, o["type"] != "socks")
	g.addTransport(cn, o, false)
}

func (g *connectionCompiler) addRaw(cn *model.Connection) {
	if cn.Outbound != nil {
		g.addOutbound(cn, maps.Clone(cn.Outbound))
		return
	}
	e := maps.Clone(cn.Endpoint)
	g.addTransport(cn, e, true)
	// Read peers from the emitted object: a router block has no peers.
	peers, _ := e["peers"].([]any)
	for _, peer := range peers {
		p, _ := peer.(obj)
		host, _ := p["address"].(string)
		g.addServer(cn, host, true)
	}
}

func (g *connectionCompiler) addStandalone(cn *model.Connection) error {
	switch cn.Type {
	case model.ConnWireGuard:
		e, host, err := wireGuard(cn)
		if err != nil {
			return err
		}
		g.addServer(cn, host, true)
		g.addTransport(cn, e, true)
	case model.ConnAmneziaWG:
		e, err := awg.Parse(cn.AmneziaWG)
		if err != nil {
			return fmt.Errorf("connection %q: amneziawg: %w", cn.ID, err)
		}
		for _, peer := range e["peers"].([]obj) {
			g.addServer(cn, peer["address"].(string), true)
		}
		g.addTransport(cn, e, true)
	case model.ConnLink:
		o, err := links.Parse(cn.Link)
		if err != nil {
			return connectionProfileError(cn, err)
		}
		g.addOutbound(cn, o)
	case model.ConnSingBox:
		g.addRaw(cn)
	}
	return nil
}

// connectionProfileError keeps saved-link repair messages free of link details.
func connectionProfileError(cn *model.Connection, err error) error {
	switch {
	case errors.Is(err, links.ErrMalformedQuery):
		return &LinkQueryError{Connection: cn.ID}
	case errors.Is(err, links.ErrLegacyTLSDisabled):
		return &linkTLSError{connection: cn.ID, feedMember: cn.Subscription != ""}
	default:
		return fmt.Errorf("connection %q: %w", cn.ID, err)
	}
}

func (g *connectionCompiler) addSubscription(c *model.Config, cn *model.Connection) error {
	member, err := subscriptionMember(cn)
	if err != nil {
		return connectionProfileError(cn, err)
	}
	if g.usedTags == nil {
		g.usedTags = make(map[string]bool, len(c.Connections))
		for i := range c.Connections {
			g.usedTags[c.Connections[i].ID] = true
		}
	}
	baseTag := "keenproxy-subscription-egress-" + cn.ID
	tag := baseTag
	for i := 1; g.usedTags[tag]; i++ {
		tag = baseTag + "-" + strconv.Itoa(i)
	}
	g.usedTags[tag] = true
	member["tag"], member["detour"] = cn.ID, tag
	egress := obj{"type": "subscription-egress", "tag": tag, "lan_interfaces": c.LAN.IngressInterfaces()}
	// sing-box applies these socket options at the detour, not at the proxy.
	for _, field := range [...]string{"connect_timeout", "tcp_fast_open", "tcp_multi_path", "udp_fragment", "domain_strategy"} {
		if value, ok := member[field]; ok {
			egress[field] = value
		}
	}
	g.outbounds = append(g.outbounds, member, egress)
	// Keep country lookup without letting feeds install LAN interception bypasses.
	if host, _ := member["server"].(string); host != "" {
		g.hosts[cn.ID] = host
	}
	return nil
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

// wireGuard checks and translates a tunnel into a sing-box userspace endpoint
// and returns its peer host. A bad endpoint is an error, never port 0.
func wireGuard(cn *model.Connection) (obj, string, error) {
	wg := cn.WireGuard
	if problems := model.WireGuardProblems(wg); len(problems) > 0 {
		return nil, "", &WireGuardError{Connection: cn.ID, Problems: problems}
	}
	host, p, err := model.ParseHostPort(wg.Peer.Endpoint)
	if err != nil {
		return nil, "", fmt.Errorf("connection %q: wireguard: %w", cn.ID, fmt.Errorf("peer.endpoint: %w", err))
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
