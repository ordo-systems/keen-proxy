package model

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/awg"
	"github.com/ordo-systems/keen-proxy/internal/links"
)

// validateConnections checks IDs before subscription and per-connection checks.
// The returned index keeps the last connection with each ID.
func (c *Config) validateConnections(allowRejectedLink func(*Connection) bool, add func(string, ...any)) map[string]*Connection {
	conns, detourTargets := c.indexConnections(add)
	c.validateSubscriptions(add, conns)
	for i := range c.Connections {
		cn := &c.Connections[i]
		carrier := conns[cn.Detour]
		routerCarrier := cn.Detour != "" && carrier.RouterCarrierInterface() != ""
		validateConnection(cn, detourTargets[cn.ID], routerCarrier, allowRejectedLink, add)
		where := fmt.Sprintf("connections[%d] %q", i, cn.ID)
		if cn.Fallback != "" || cn.Disabled || c.FeedDisabled(cn.Subscription) {
			if tag := "failover-" + cn.ID; conns[tag] != nil {
				add("%s: failover selector tag %q collides with a connection id", where, tag)
			}
		}
		validateDetourReference(where, cn, carrier, routerCarrier, add)
		c.validateFallbackReference(where, cn, conns, add)
	}
	return conns
}

// indexConnections records every definition and the requested detour targets,
// even when a definition has an invalid or duplicate ID.
func (c *Config) indexConnections(add func(string, ...any)) (map[string]*Connection, map[string]bool) {
	conns := make(map[string]*Connection, len(c.Connections))
	var detourTargets map[string]bool
	for i := range c.Connections {
		cn := &c.Connections[i]
		switch {
		case cn.ID == "":
			add("connections[%d]: empty id", i)
		case cn.ID == TargetDirect || cn.ID == TargetBlock:
			add("connections[%d]: id %q is reserved", i, cn.ID)
		case conns[cn.ID] != nil:
			add("connections[%d]: duplicate id %q", i, cn.ID)
		}
		conns[cn.ID] = cn
		if cn.Detour != "" {
			if detourTargets == nil {
				detourTargets = make(map[string]bool)
			}
			detourTargets[cn.Detour] = true
		}
	}
	return conns, detourTargets
}

// validateFallbackReference checks the named edge before looking for a cycle.
func (c *Config) validateFallbackReference(where string, cn *Connection, conns map[string]*Connection, add func(string, ...any)) {
	switch {
	case cn.Fallback == "" || cn.Fallback == TargetDirect:
	case cn.Fallback == cn.ID:
		add("%s: fallback cannot be the connection itself", where)
	case cn.Fallback == TargetBlock:
		add("%s: fallback must be a connection or direct, not block", where)
	case conns[cn.Fallback] == nil:
		add("%s: unknown fallback %q", where, cn.Fallback)
	default:
		if chain, repeat := c.fallbackChain(cn.ID); repeat != "" {
			add("%s: fallback cycle: %s → %s", where, strings.Join(chain, " → "), repeat)
		}
	}
}

// MalformedLinkQueryReason is shared by draft and startup rejection; it does
// not expose the unparseable query, which may contain credentials.
const MalformedLinkQueryReason = "link has a malformed query; correct the link and apply"

// validateConnection checks that the selected protocol has exactly one valid description.
func validateConnection(cn *Connection, detourTarget, routerCarrier bool, allowRejectedLink func(*Connection) bool, add func(string, ...any)) {
	where := fmt.Sprintf("connection %q", cn.ID)
	set := 0
	for _, has := range []bool{cn.WireGuard != nil, cn.AmneziaWG != "", cn.Link != "", cn.Outbound != nil, cn.Endpoint != nil, cn.TrustTunnel != nil} {
		if has {
			set++
		}
	}
	if set > 1 {
		add("%s: multiple connection definitions; expected one", where)
	}

	var outbound, awgEndpoint map[string]any
	switch cn.Type {
	case ConnWireGuard:
		if cn.WireGuard == nil {
			add("%s: missing wireguard section", where)
			return
		}
		validateWireGuard(cn.ID, cn.WireGuard, add)
	case ConnAmneziaWG:
		awgEndpoint = validateConnectionAWG(where, cn.AmneziaWG, add)
	case ConnLink:
		outbound = validateConnectionLink(where, cn, allowRejectedLink, add)
	case ConnSingBox:
		outbound = cn.Outbound
		obj := outbound
		if obj == nil {
			obj = cn.Endpoint
		}
		if obj == nil {
			add("%s: outbound or endpoint is required", where)
			return
		}
		validateRawSingBoxObject(where, obj, add)
	case ConnTrustTunnel:
		// normalizeConnections already reported why this legacy type was not rewritten.
	default:
		add("%s: unknown type %q (wireguard, amneziawg, link, singbox)", where, cn.Type)
	}
	if cn.Detour != "" {
		validateDetourSource(cn, outbound, awgEndpoint, routerCarrier, add)
	} else if detourTarget {
		validateDetourCarrier(cn, awgEndpoint, add)
	}
}

// validateConnectionAWG returns a parsed endpoint only when the profile is usable for detour checks.
func validateConnectionAWG(where, profile string, add func(string, ...any)) map[string]any {
	if profile == "" {
		add("%s: missing amneziawg profile", where)
		return nil
	}
	endpoint, err := awg.Parse(profile)
	if err != nil {
		add("%s: amneziawg: %v", where, err)
		return nil
	}
	return endpoint
}

// validateConnectionLink leaves saved, unparseable legacy links inactive and redacts malformed queries.
func validateConnectionLink(where string, cn *Connection, allowRejectedLink func(*Connection) bool, add func(string, ...any)) map[string]any {
	if cn.Link == "" {
		add("%s: missing link", where)
		return nil
	}
	outbound, err := links.Parse(cn.Link)
	if err == nil {
		return outbound
	}
	malformedQuery := errors.Is(err, links.ErrMalformedQuery)
	if (malformedQuery || errors.Is(err, links.ErrLegacyTLSDisabled)) && allowRejectedLink != nil && allowRejectedLink(cn) {
		return nil
	}
	if malformedQuery {
		add("%s: %s", where, MalformedLinkQueryReason)
	} else {
		add("%s: link: %v", where, err)
	}
	return nil
}

// validateRawSingBoxObject checks the type and reserves the derived tag for compilation.
func validateRawSingBoxObject(where string, obj map[string]any, add func(string, ...any)) {
	if t, _ := obj["type"].(string); t == "" {
		add("%s: sing-box object is missing type", where)
	}
	if _, ok := obj["tag"]; ok {
		add("%s: tag must not be set; it is derived from id", where)
	}
}

// validateWireGuard checks tunnel addresses, endpoint syntax, and required key
// fields. Saved configurations must keep loading with these rules; stricter
// peer checks live in WireGuardProblems.
func validateWireGuard(id string, wg *WireGuard, add func(string, ...any)) {
	if wg.PrivateKey == "" {
		add("connection %q: empty private_key", id)
	}
	if len(wg.Address) == 0 {
		add("connection %q: missing address", id)
	}
	for _, a := range wg.Address {
		if _, err := netip.ParsePrefix(a); err != nil {
			add("connection %q: address %q: %v", id, a, err)
		}
	}
	if _, _, err := net.SplitHostPort(wg.Peer.Endpoint); err != nil {
		add("connection %q: peer.endpoint: %v", id, err)
	}
	if wg.Peer.PublicKey == "" {
		add("connection %q: empty peer.public_key", id)
	}
}
