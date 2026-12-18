package model

import (
	"slices"
	"strings"
)

// Connection types select exactly one protocol description.
const (
	ConnWireGuard   = "wireguard"   // WireGuard through sing-box
	ConnAmneziaWG   = "amneziawg"   // AmneziaWG .conf through sing-box-lx
	ConnLink        = "link"        // vless://, vmess://, trojan://, ss://, hysteria2://, tuic://, anytls://, socks5://, tt:// link
	ConnSingBox     = "singbox"     // raw sing-box outbound or endpoint
	ConnTrustTunnel = "trusttunnel" // legacy input type; normalized to link before validation
)

// Connection defines one outbound protocol and its optional detour and fallback.
type Connection struct {
	ID   string `yaml:"id" json:"id"`
	Name string `yaml:"name" json:"name"`
	Type string `yaml:"type" json:"type"`
	// Disabled retains the profile and incoming references while excluding the
	// tunnel from runtime use. Configured fallbacks remain available.
	Disabled  bool       `yaml:"disabled,omitempty" json:"disabled,omitempty"`
	WireGuard *WireGuard `yaml:"wireguard,omitempty" json:"wireguard,omitempty"`
	AmneziaWG string     `yaml:"amneziawg,omitempty" json:"amneziawg,omitempty"`
	Link      string     `yaml:"link,omitempty" json:"link,omitempty"`
	// Outbound or Endpoint contains a sing-box object with its tag derived from ID.
	// A singbox connection must set exactly one of these fields.
	Outbound    map[string]any `yaml:"outbound,omitempty" json:"outbound,omitempty"`
	Endpoint    map[string]any `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	TrustTunnel *TrustTunnel   `yaml:"trusttunnel,omitempty" json:"trusttunnel,omitempty"`
	// Detour names the standalone native tunnel or router interface that carries
	// the dial to this connection's peer. Only one typed edge is allowed per
	// path. The carrier's fallback does not redirect that dial.
	Detour string `yaml:"detour,omitempty" json:"detour,omitempty"`
	// Fallback names another connection or direct. After Failover.DownAfter of
	// failure, traffic follows this chain to the next available member.
	Fallback string `yaml:"fallback,omitempty" json:"fallback,omitempty"`
	// Subscription marks a connection materialized from a subscription feed.
	// Refresh replaces only connections owned by that subscription; members
	// cannot carry their own fallback.
	Subscription string `yaml:"subscription,omitempty" json:"subscription,omitempty"`
}

// RouterCarrierInterface identifies the exact standalone direct profile that
// can provide a socket binding. Unlike native carriers it is not a dialer
// dependency. Disabled profiles still describe a carrier, but cannot carry dials.
func (cn *Connection) RouterCarrierInterface() string {
	if cn == nil || cn.Type != ConnSingBox || cn.Endpoint != nil || cn.Detour != "" || cn.Subscription != "" ||
		len(cn.Outbound) != 2 || cn.Outbound["type"] != "direct" {
		return ""
	}
	name, _ := cn.Outbound["bind_interface"].(string)
	// Linux SO_BINDTODEVICE can truncate long or NUL-terminated names.
	if len(name) > 15 || strings.TrimSpace(name) == "" || strings.IndexByte(name, 0) >= 0 {
		return ""
	}
	return name
}

// FailoverTagPrefix plus a connection ID names its fallback selector.
const FailoverTagPrefix = "failover-"

// SubscriptionTagPrefix plus a subscription ID names its selector.
const SubscriptionTagPrefix = "subscription-"

// FailoverSelectorTag returns the fallback selector tag for cn, or the empty
// string when cn has no selector.
func (c *Config) FailoverSelectorTag(cn *Connection) string {
	if cn.Fallback == "" && !cn.Disabled && !c.FeedDisabled(cn.Subscription) {
		return ""
	}
	return FailoverTagPrefix + cn.ID
}

// Chain returns a connection and its fallbacks in priority order, or just the
// connection if none are configured. Validate rejects cyclic chains.
func (c *Config) Chain(id string) []string {
	chain, _ := c.fallbackChain(id)
	return chain
}

// fallbackChain stops before a repeated ID and returns it for validation.
// As in Chain, the first connection with each ID supplies its fallback.
func (c *Config) fallbackChain(id string) ([]string, string) {
	chain := []string{id}
	for cur := id; ; {
		var next string
		for _, cn := range c.Connections {
			if cn.ID == cur {
				next = cn.Fallback
				break
			}
		}
		if next == "" || slices.Contains(chain, next) {
			return chain, next
		}
		chain = append(chain, next)
		cur = next
	}
}

// TrustTunnel is the legacy external-client section. It is accepted when a
// file or API body is loaded and cleared by normalization, so a saved
// configuration does not keep binary or socks_port.
type TrustTunnel struct {
	Link      string `yaml:"link" json:"link"`                                 // tt://?…
	Binary    string `yaml:"binary,omitempty" json:"binary,omitempty"`         // obsolete external client path
	SocksPort uint16 `yaml:"socks_port,omitempty" json:"socks_port,omitempty"` // obsolete local SOCKS5 port
}

// WireGuard configures a userspace tunnel and its single peer.
type WireGuard struct {
	PrivateKey string   `yaml:"private_key" json:"private_key"`
	Address    []string `yaml:"address" json:"address"`
	MTU        uint32   `yaml:"mtu,omitempty" json:"mtu,omitempty"` // bytes; zero uses the engine default
	Peer       WGPeer   `yaml:"peer" json:"peer"`
}

// WGPeer supplies the remote endpoint, keys, and allowed tunnel destinations.
type WGPeer struct {
	Endpoint     string   `yaml:"endpoint" json:"endpoint"` // host:port
	PublicKey    string   `yaml:"public_key" json:"public_key"`
	PresharedKey string   `yaml:"preshared_key,omitempty" json:"preshared_key,omitempty"`
	AllowedIPs   []string `yaml:"allowed_ips,omitempty" json:"allowed_ips,omitempty"`
	Keepalive    uint16   `yaml:"keepalive,omitempty" json:"keepalive,omitempty"` // seconds; zero omits persistent keepalive
}
