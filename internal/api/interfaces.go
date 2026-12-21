package api

import (
	"crypto/sha256"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
)

// routerInterface identifies a kernel device. Label is optional display metadata;
// Up is the administrative link flag, not a reachability result.
type routerInterface struct {
	Name                       string   `json:"name"`
	Label                      string   `json:"label,omitempty"`
	Up                         bool     `json:"up"`
	Kind                       string   `json:"kind,omitempty"`         // positively identified link type
	Role                       string   `json:"role,omitempty"`         // wan is an exclusion hint, not proof of provider use
	IPv4Subnets                []string `json:"ipv4_subnets,omitempty"` // canonical directly assigned prefixes
	DNSVPN                     bool     `json:"dns_vpn,omitempty"`
	Missing                    bool     `json:"missing,omitempty"` // saved name absent from the kernel inventory
	Ingress                    string   `json:"ingress"`           // active, skipped, unselected or unknown
	IngressReason              string   `json:"ingress_reason"`
	DiscoveryWarning           string   `json:"discovery_warning,omitempty"`            // current evidence, not installed state
	LANConfirmationCandidate   string   `json:"lan_confirmation_candidate,omitempty"`   // current topology fingerprint, not consent
	LANConfirmationUnavailable bool     `json:"lan_confirmation_unavailable,omitempty"` // topology could not be checked
	LegacyIngressException     bool     `json:"legacy_ingress_exception,omitempty"`     // installed through legacy compatibility
}

func demoDNSVPN(device string) bool { return device == "wg0" }

func (s *Server) interfaces(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.isDemo() {
		rows := []routerInterface{
			{Name: "br0", Label: "LAN", Up: true, Kind: "bridge", Role: "lan", IPv4Subnets: []string{"192.168.7.0/24"}},
			{Name: "br-guest", Label: "Guest", Up: true, Kind: "bridge", Role: "lan", IPv4Subnets: []string{"192.168.50.0/24"}},
			{Name: "eth3", Label: "Internet", Up: true, Kind: "ether", Role: "wan", IPv4Subnets: []string{"198.51.100.0/24"}},
			{Name: "nwg0", Label: "Home WireGuard", Up: true, Kind: "wireguard", Role: "vpn-server", IPv4Subnets: []string{"10.20.0.0/24"}},
			{Name: "wg0", Kind: "wireguard", Role: "vpn-candidate"},
		}
		lan, applied, known, _ := s.interfaceIngressSnapshot()
		writeJSON(w, http.StatusOK, describeInterfaces(rows, nil, interfaceTopology{}, lan, wanroles.View{}, applied, known, demoDNSVPN))
		return
	}
	links, err := net.Interfaces()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "router interfaces unavailable")
		return
	}
	ifaceTopo := readInterfaceTopology()
	ndm, roles := readNDMInterfaces(r.Context(), links)
	lan, applied, known, scopedIngress := s.interfaceIngressSnapshot()
	rows := interfaceInventory(links, ifaceTopo, ndm, lan, (*net.Interface).Addrs)
	verifyDNSVPN := func(device string) bool { return daemon.VerifiedDNSRouterVPN(device, lan) }
	rows = describeInterfaces(rows, links, ifaceTopo, lan, roles, applied, known, verifyDNSVPN)
	addLANConfirmationCandidates(rows, lan, scopedIngress, topology.ReadTopology)
	writeJSON(w, http.StatusOK, rows)
}

// Offer only a fresh topology candidate for an exact, present Linux ingress.
// The installed status and discovery warnings remain independent of this hint.
func addLANConfirmationCandidates(rows []routerInterface, lan model.LAN, scopedIngress string, readTopology func(model.LAN) (topology.Topology, error)) {
	configured := lan.IngressInterfaces()
	presentIngress := func(row routerInterface) bool {
		return !row.Missing && row.Name != scopedIngress && slices.Contains(configured, row.Name)
	}
	if !slices.ContainsFunc(rows, presentIngress) {
		return
	}
	topo, err := readTopology(lan)
	for i := range rows {
		row := &rows[i]
		if !presentIngress(*row) {
			continue
		}
		if err != nil {
			row.LANConfirmationUnavailable = true
			continue
		}
		candidate := topo.LANConfirmationCandidates[row.Name]
		if len(candidate) == 2*sha256.Size && strings.Trim(candidate, "0123456789abcdef") == "" {
			row.LANConfirmationCandidate = candidate
		}
	}
}

// Keep the saved membership and installed snapshot in the same generation.
func (s *Server) interfaceIngressSnapshot() (model.LAN, topology.IngressSelection, bool, string) {
	if source, ok := s.appliedIngressPort(); ok {
		return source.AppliedIngress()
	}
	if cfg := s.D.Config(); cfg != nil {
		var scopedIngress string
		if cfg.OpenWrtScope != nil {
			scopedIngress = cfg.OpenWrtScope.Ingress
		}
		return cfg.LAN, topology.IngressSelection{}, false, scopedIngress
	}
	return model.LAN{}, topology.IngressSelection{}, false, ""
}

// describeInterfaces keeps discovery hints separate from the daemon's installed state.
func describeInterfaces(rows []routerInterface, links []net.Interface, ifaceTopo interfaceTopology, lan model.LAN, roles wanroles.View, applied topology.IngressSelection, known bool, dnsVPN func(string) bool) []routerInterface {
	ingress := lan.IngressInterfaces()
	warnings, manualWAN, aliases := interfaceUplinkWarnings(links, ifaceTopo, lan, roles.Protected)
	wans := slices.DeleteFunc(lan.WANInterfaces(), func(name string) bool { return aliases[name] })
	rows = appendMissingInterfaceRows(rows, links, slices.Concat(ingress, wans))
	for i := range rows {
		row := &rows[i]
		selected := slices.Contains(ingress, row.Name)
		configuredWAN := lan.IsWAN(row.Name)
		warning := interfaceDiscoveryWarning(row, configuredWAN, warnings, roles)
		// Firmware egress evidence protects LAN ingress but does not disqualify
		// a verified outbound tunnel from carrying encrypted DNS.
		if !row.Missing && row.Kind == "wireguard" && !selected && !configuredWAN && manualWAN[row.Name] == "" {
			row.DNSVPN = dnsVPN(row.Name)
		}
		row.Ingress, row.IngressReason = interfaceIngress(*row, selected, applied, known)
		row.LegacyIngressException = row.Ingress == "active" && row.Name == applied.LegacyInterface
		row.DiscoveryWarning = warning
	}
	return rows
}

// appendMissingInterfaceRows preserves inventory order and adds each absent
// configured name once, in configuration order.
func appendMissingInterfaceRows(rows []routerInterface, links []net.Interface, configured []string) []routerInterface {
	names := make(map[string]bool, len(links)+len(rows)+1)
	names[""] = true // An unset configured name must not create a placeholder.
	for _, link := range links {
		// In particular, omitted loopback devices are present, not missing.
		names[link.Name] = true
	}
	for _, row := range rows {
		names[row.Name] = true
	}
	for _, name := range configured {
		if !names[name] {
			rows = append(rows, routerInterface{Name: name, Missing: true})
			names[name] = true
		}
	}
	return rows
}

// interfaceDiscoveryWarning applies label and role evidence independently of
// the installed ingress status and returns the highest-priority warning.
func interfaceDiscoveryWarning(row *routerInterface, configuredWAN bool, warnings map[string]string, roles wanroles.View) string {
	var warning string
	if !row.Missing {
		warning = warnings[row.Name]
		// A protected firmware identity without a label may be ambiguous.
		// Do not replace that decision with legacy address-based metadata.
		if label := roles.Labels[row.Name]; label != "" || roles.Protected[row.Name] != "" {
			row.Label = label
		}
	}
	switch {
	case configuredWAN:
		row.Role = "wan"
		return "configured WAN interface"
	case warning != "":
		row.Role = "wan"
	case row.Role == "wan":
		return "interface discovery reports uplink evidence"
	}
	return warning
}

func interfaceIngress(row routerInterface, selected bool, applied topology.IngressSelection, known bool) (string, string) {
	if !selected {
		if row.Missing {
			return "unselected", "Interface is missing and is not configured for interception."
		}
		return "unselected", "Not configured for interception."
	}
	if known {
		if reason := applied.Reason(row.Name); reason != "" {
			return "skipped", reason
		}
		if !row.Missing && slices.Contains(applied.Interfaces, row.Name) {
			return "active", "Interception is installed on this interface."
		}
	}
	if row.Missing {
		return "unknown", "Interface is missing; installed ingress state is unknown."
	}
	return "unknown", "Installed ingress state is unknown."
}

// validateDNSRouterVPN substitutes topology only for the offline demo.
func (s *Server) validateDNSRouterVPN(cfg *model.Config) error {
	if s.isDemo() {
		return daemon.ValidateDNSRouterVPN(cfg, demoDNSVPN)
	}
	return daemon.ValidateDNSRouterVPN(cfg, nil)
}
