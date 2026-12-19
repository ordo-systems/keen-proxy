package model

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// LAN identifies the client-facing and provider network interfaces.
type LAN struct {
	Interface            string            `yaml:"interface" json:"interface"` // primary ingress and panel URL
	WAN                  string            `yaml:"wan" json:"wan"`             // optional primary manual exclusion
	AdditionalInterfaces lanInterfaceNames `yaml:"additional_interfaces,omitempty" json:"additional_interfaces,omitempty"`
	// AdditionalWANs adds manual exclusions without selecting an egress route.
	AdditionalWANs wanInterfaceNames `yaml:"additional_wans,omitempty" json:"additional_wans,omitempty"`
	// ConfirmedLANs binds an expert confirmation to the selected ingress and its observed topology.
	ConfirmedLANs map[string]string `yaml:"confirmed_lans,omitempty" json:"confirmed_lans,omitempty"`
	// StrictIngress records that the daemon must not use legacy single-ingress compatibility.
	StrictIngress bool `yaml:"strict_ingress,omitempty" json:"strict_ingress,omitempty"`
}

type lanInterfaceNames []string

func (names *lanInterfaceNames) UnmarshalYAML(node *yaml.Node) error {
	return decodeInterfaceNames(node, "lan.additional_interfaces", (*[]string)(names))
}

type wanInterfaceNames []string

func (names *wanInterfaceNames) UnmarshalYAML(node *yaml.Node) error {
	return decodeInterfaceNames(node, "lan.additional_wans", (*[]string)(names))
}

// decodeInterfaceNames stops YAML from coercing numbers or skipping null members.
func decodeInterfaceNames(node *yaml.Node, field string, names *[]string) error {
	if node.Kind != yaml.SequenceNode {
		return fmt.Errorf("%s: expected a list of interface names", field)
	}
	out := make([]string, len(node.Content))
	for i, entry := range node.Content {
		if entry.Kind == yaml.AliasNode {
			entry = entry.Alias
		}
		if entry == nil || entry.Kind != yaml.ScalarNode || entry.ShortTag() != "!!str" {
			return fmt.Errorf("%s[%d]: expected an interface name string", field, i)
		}
		out[i] = entry.Value
	}
	*names = out
	return nil
}

// IngressInterfaces returns the configured client interfaces, primary first.
func (l LAN) IngressInterfaces() []string {
	return slices.Concat([]string{l.Interface}, l.AdditionalInterfaces)
}

// WANInterfaces returns the manual interception exclusions, with the primary
// WAN first when set and without aliasing the configuration slice.
func (l LAN) WANInterfaces() []string {
	if l.WAN == "" {
		return slices.Clone(l.AdditionalWANs)
	}
	return slices.Concat([]string{l.WAN}, l.AdditionalWANs)
}

// IsWAN reports whether name is a configured manual WAN exclusion.
func (l LAN) IsWAN(name string) bool {
	return name != "" && (name == l.WAN || slices.Contains(l.AdditionalWANs, name))
}

func (l LAN) validate(add func(string, ...any)) {
	wans := l.validateWANExclusions(add)
	validateLANIngressName("lan.interface", l.Interface, add)
	// Keep historical single-ingress loopback setups loadable unless excluded
	// as WAN; multi-LAN interception requires real client-facing links.
	if wans[l.Interface] || (l.Interface == "lo" && len(l.AdditionalInterfaces) != 0) {
		add("lan.interface: cannot use loopback or the configured WAN interface")
	}
	if len(l.AdditionalInterfaces) == 0 && len(l.ConfirmedLANs) == 0 {
		return
	}
	ingress := l.validateAdditionalIngress(wans, add)
	l.validateConfirmedLANs(ingress, wans, add)
}

// validateWANExclusions reports invalid or repeated list members but still
// collects them as exact exclusions for later checks.
func (l LAN) validateWANExclusions(add func(string, ...any)) map[string]bool {
	wans := make(map[string]bool)
	if l.WAN != "" {
		// The legacy scalar is an opaque exact-match exclusion, not a rule operand.
		wans[l.WAN] = true
	}
	for i, name := range l.AdditionalWANs {
		field := fmt.Sprintf("lan.additional_wans[%d]", i)
		// Exclusions can match Linux alternate names (128 bytes including NUL).
		if name == "lo" || !validLiteralInterfaceName(name, 127) {
			add("%s: expected one non-loopback interface name", field)
		}
		if wans[name] {
			add("%s: duplicate interface %q", field, name)
		}
		wans[name] = true
	}
	return wans
}

// validateAdditionalIngress checks list members and collects all selected
// names, including the primary, for confirmation validation.
func (l LAN) validateAdditionalIngress(wans map[string]bool, add func(string, ...any)) map[string]bool {
	seen := make(map[string]bool, len(l.AdditionalInterfaces))
	seen[l.Interface] = true
	for i, name := range l.AdditionalInterfaces {
		field := fmt.Sprintf("lan.additional_interfaces[%d]", i)
		validateLANIngressName(field, name, add)
		if name == "lo" || wans[name] {
			add("%s: cannot use loopback or the configured WAN interface", field)
		}
		if seen[name] {
			add("%s: duplicate interface %q", field, name)
		}
		seen[name] = true
	}
	return seen
}

// validateLANIngressName checks literal syntax, not the presence of a link.
func validateLANIngressName(field, name string, add func(string, ...any)) {
	if !validIngressName(name) {
		add("%s: expected one interface name (use lan.additional_interfaces for more)", field)
	}
}

func (l LAN) validateConfirmedLANs(ingress, wans map[string]bool, add func(string, ...any)) {
	for _, name := range slices.Sorted(maps.Keys(l.ConfirmedLANs)) {
		field := fmt.Sprintf("lan.confirmed_lans[%q]", name)
		switch {
		case name == "lo" || !validIngressName(name):
			add("%s: expected one non-loopback interface name", field)
		case wans[name]:
			add("%s: cannot confirm a configured WAN interface", field)
		case !ingress[name]:
			add("%s: expected a selected ingress interface", field)
		}
		digest := l.ConfirmedLANs[name]
		if len(digest) != 2*sha256.Size || strings.Trim(digest, "0123456789abcdef") != "" {
			add("%s: expected a SHA-256 digest of 64 lowercase hex characters", field)
		}
	}
}

// Restrict names to literal Linux interface tokens safe for iptables-restore.
func validIngressName(name string) bool {
	return validLiteralInterfaceName(name, 15)
}

func validLiteralInterfaceName(name string, maxBytes int) bool {
	if len(name) == 0 || len(name) > maxBytes || name == "." || name == ".." || name[0] == '-' || name[len(name)-1] == '+' {
		return false
	}
	for _, ch := range name {
		if ch < '!' || ch > '~' || strings.ContainsRune(`!"',/:#\*?[]`, ch) {
			return false
		}
	}
	return true
}

// MaxFirewallRules bounds the interface-scoped iptables rules a multi-interface
// plan may install. Validation estimates the expanded count before neighbor
// addresses are known; Compile rechecks the resolved plan against this limit.
const MaxFirewallRules = 16_384

// boundMultiLANRules caps interface-scoped rules before compilation, including
// client policies whose ARP addresses may appear after Apply.
func (c *Config) boundMultiLANRules(matches []BypassMatch, add func(string, ...any)) {
	if len(c.LAN.AdditionalInterfaces) == 0 {
		return
	}
	// Two DNS redirects, up to four guard rules, and at most three rules per
	// bypass address or participating source (TCP, UDP and QUIC).
	perInterface := 6 + 3*(len(c.DNS.BypassSources)+len(c.Networks)+len(c.Clients))
	remaining := MaxFirewallRules - ScopedBypassCount(matches, c.Intercept.Mode)
	if len(c.LAN.AdditionalInterfaces)+1 > remaining/perInterface {
		add("lan.additional_interfaces: exceeds the multi-interface firewall rule budget; reduce interfaces, source policies or bypass rules")
	}
}
