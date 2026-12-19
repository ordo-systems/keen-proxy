package model

const (
	FirewallBackendIPTables = "iptables"
	FirewallBackendNFTables = "nftables"
)

// Firewall selects the interception backend without changing the interception mode.
type Firewall struct {
	Backend string `yaml:"backend,omitempty" json:"backend,omitempty"`
}

// EffectiveBackend keeps existing configurations on iptables unless opted in.
func (f Firewall) EffectiveBackend() string {
	if f.Backend == "" {
		return FirewallBackendIPTables
	}
	return f.Backend
}
