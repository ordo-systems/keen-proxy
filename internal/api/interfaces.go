package api

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/ordo-systems/keen-proxy/internal/daemon"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/wanroles"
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

func (s *Server) interfaces(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if _, demo := s.D.(*Demo); demo {
		rows := []routerInterface{
			{Name: "br0", Label: "LAN", Up: true, Kind: "bridge", Role: "lan", IPv4Subnets: []string{"192.168.7.0/24"}},
			{Name: "br-guest", Label: "Guest", Up: true, Kind: "bridge", Role: "lan", IPv4Subnets: []string{"192.168.50.0/24"}},
			{Name: "eth3", Label: "Internet", Up: true, Kind: "ether", Role: "wan", IPv4Subnets: []string{"198.51.100.0/24"}},
			{Name: "nwg0", Label: "Home WireGuard", Up: true, Kind: "wireguard", Role: "vpn-server", IPv4Subnets: []string{"10.20.0.0/24"}},
			{Name: "wg0", Kind: "wireguard", Role: "vpn-candidate"},
		}
		lan, applied, known, _ := interfaceIngressSnapshot(s.D)
		writeJSON(w, http.StatusOK, describeInterfaces(rows, nil, interfaceTopology{}, lan, wanroles.View{}, applied, known, demoDNSVPN))
		return
	}
	links, err := net.Interfaces()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "router interfaces unavailable")
		return
	}
	topology := readInterfaceTopology()
	ndm, roles := readNDMInterfaces(r.Context(), links)
	lan, applied, known, scopedIngress := interfaceIngressSnapshot(s.D)
	rows := interfaceInventory(links, topology, ndm, lan, (*net.Interface).Addrs)
	verifyDNSVPN := func(device string) bool { return daemon.VerifiedDNSRouterVPN(device, lan) }
	rows = describeInterfaces(rows, links, topology, lan, roles, applied, known, verifyDNSVPN)
	addLANConfirmationCandidates(rows, lan, scopedIngress, netfilter.ReadTopology)
	writeJSON(w, http.StatusOK, rows)
}

// Offer only a fresh netfilter candidate for an exact, present Linux ingress.
// The installed status and discovery warnings remain independent of this hint.
func addLANConfirmationCandidates(rows []routerInterface, lan model.LAN, scopedIngress string, readTopology func(model.LAN) (netfilter.Topology, error)) {
	configured := lan.IngressInterfaces()
	presentIngress := func(row routerInterface) bool {
		return !row.Missing && row.Name != scopedIngress && slices.Contains(configured, row.Name)
	}
	if !slices.ContainsFunc(rows, presentIngress) {
		return
	}
	topology, err := readTopology(lan)
	for i := range rows {
		row := &rows[i]
		if !presentIngress(*row) {
			continue
		}
		if err != nil {
			row.LANConfirmationUnavailable = true
			continue
		}
		candidate := topology.LANConfirmationCandidates[row.Name]
		if len(candidate) == 2*sha256.Size && strings.Trim(candidate, "0123456789abcdef") == "" {
			row.LANConfirmationCandidate = candidate
		}
	}
}

// Keep the saved membership and installed snapshot in the same generation.
func interfaceIngressSnapshot(d Daemon) (model.LAN, netfilter.IngressSelection, bool, string) {
	if source, ok := d.(interface {
		AppliedIngress() (model.LAN, netfilter.IngressSelection, bool, string)
	}); ok {
		return source.AppliedIngress()
	}
	if cfg := d.Config(); cfg != nil {
		var scopedIngress string
		if cfg.OpenWrtScope != nil {
			scopedIngress = cfg.OpenWrtScope.Ingress
		}
		return cfg.LAN, netfilter.IngressSelection{}, false, scopedIngress
	}
	return model.LAN{}, netfilter.IngressSelection{}, false, ""
}

// describeInterfaces keeps discovery hints separate from the daemon's installed state.
func describeInterfaces(rows []routerInterface, links []net.Interface, topology interfaceTopology, lan model.LAN, roles wanroles.View, applied netfilter.IngressSelection, known bool, dnsVPN func(string) bool) []routerInterface {
	ingress := lan.IngressInterfaces()
	warnings, manualWAN, aliases := interfaceUplinkWarnings(links, topology, lan, roles.Protected)
	names := make(map[string]bool, len(links)+len(rows))
	for _, link := range links {
		// In particular, omitted loopback devices are present, not missing.
		names[link.Name] = true
	}
	for _, row := range rows {
		names[row.Name] = true
	}
	wans := lan.WANInterfaces()
	wans = slices.DeleteFunc(wans, func(name string) bool { return aliases[name] })
	for _, name := range slices.Concat(ingress, wans) {
		if name != "" && !names[name] {
			rows = append(rows, routerInterface{Name: name, Missing: true})
			names[name] = true
		}
	}
	for i := range rows {
		row := &rows[i]
		selected := slices.Contains(ingress, row.Name)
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
		case lan.IsWAN(row.Name):
			row.Role, warning = "wan", "configured WAN interface"
		case warning != "":
			row.Role = "wan"
		case row.Role == "wan":
			warning = "interface discovery reports uplink evidence"
		}
		// Firmware egress evidence protects LAN ingress but does not disqualify
		// a verified outbound tunnel from carrying encrypted DNS.
		if !row.Missing && row.Kind == "wireguard" && !selected && !lan.IsWAN(row.Name) && manualWAN[row.Name] == "" {
			row.DNSVPN = dnsVPN(row.Name)
		}
		row.Ingress, row.IngressReason = interfaceIngress(*row, selected, applied, known)
		row.LegacyIngressException = row.Ingress == "active" && row.Name == applied.LegacyInterface
		row.DiscoveryWarning = warning
	}
	return rows
}

func interfaceIngress(row routerInterface, selected bool, applied netfilter.IngressSelection, known bool) (string, string) {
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
	if _, demo := s.D.(*Demo); demo {
		return daemon.ValidateDNSRouterVPN(cfg, demoDNSVPN)
	}
	return daemon.ValidateDNSRouterVPN(cfg, nil)
}

// readNDMInterfaces never runs a shell or consults PATH. Other firmware and
// unavailable NDM both leave the kernel inventory usable.
func readNDMInterfaces(ctx context.Context, links []net.Interface) (map[netip.Addr]ndmInterface, wanroles.View) {
	if info, err := os.Stat("/var/run/ndm.core.socket"); err != nil || info.Mode()&os.ModeSocket == 0 {
		return nil, wanroles.View{}
	}
	return ndmInterfacesFromCLI(ctx, links, exec.CommandContext)
}

const (
	ndmShowInterfaces      = "show interface"
	ndmShowWireGuardServer = "show wireguard-server"
)

func ndmInterfacesFromCLI(ctx context.Context, links []net.Interface, commandContext func(context.Context, string, ...string) *exec.Cmd) (map[netip.Addr]ndmInterface, wanroles.View) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	raw := readNDM(ctx, ndmShowInterfaces, commandContext)
	ndm := ndmInterfaces(raw)
	for _, entry := range ndm {
		if entry.record > 0 && entry.wireguard {
			markNDMWireGuardServer(ndm, readNDM(ctx, ndmShowWireGuardServer, commandContext))
			break
		}
	}
	return ndm, wanroles.FromInventory(ctx, links, raw)
}

func readNDM(ctx context.Context, command string, commandContext func(context.Context, string, ...string) *exec.Cmd) []byte {
	if ctx.Err() != nil || command != ndmShowInterfaces && command != ndmShowWireGuardServer {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := commandContext(ctx, "/bin/ndmc", "-c", command)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil
	}
	// CLI status errors are possible on either stream regardless of exit code.
	cmd.Stderr = cmd.Stdout
	defer stdout.Close()
	// Closing our read end on cancellation also handles inherited stdout.
	stop := context.AfterFunc(ctx, func() { _ = stdout.Close() })
	defer stop()
	if cmd.Start() != nil {
		return nil
	}
	const maxOutput = 1 << 20
	raw, readErr := io.ReadAll(io.LimitReader(stdout, maxOutput+1))
	if readErr != nil || len(raw) > maxOutput {
		cancel()
	}
	if err := cmd.Wait(); err != nil || ctx.Err() != nil || readErr != nil || len(raw) > maxOutput {
		return nil
	}
	return raw
}

type ndmInterface struct {
	record        int
	id            string
	systemName    string
	label         string
	wireguard     bool
	defaultGW     bool
	vpnServer     bool
	assignedAddrs []netip.Addr // includes any shared addresses omitted from positive matches
}

// ndmInterfaces reads top-level fields, not nested peer or link records.
// Keenetic interface IDs are not Linux device names. Duplicate addresses on
// the NDM side cannot identify a link, even if only one record has a label.
func ndmInterfaces(raw []byte) map[netip.Addr]ndmInterface {
	return parseNDMInterfaces(raw, false)
}

func parseNDMInterfaces(raw []byte, single bool) map[netip.Addr]ndmInterface {
	if len(raw) == 0 {
		return nil
	}
	records := make(map[netip.Addr]ndmInterface)
	var idRecords map[string]int
	if !single {
		idRecords = make(map[string]int)
	}
	duplicateID := false
	var addresses []netip.Addr
	var info ndmInterface
	column := -2 // No top-level record; -1 means the header is waiting for its id.
	inWireGuard := false
	if single {
		// The dedicated server command can return a single unheaded record.
		info.record, column = 1, -1
	}
	flush := func() {
		if !single && info.wireguard && len(addresses) > 1 {
			info.assignedAddrs = slices.Clone(addresses)
		}
		for _, address := range addresses {
			if previous, duplicate := records[address]; duplicate {
				// The match is unusable for enrichment, but neither record
				// can rule out that this address belongs to an uplink or VPN.
				records[address] = ndmInterface{
					record:    -1,
					wireguard: previous.wireguard || info.wireguard,
					defaultGW: previous.defaultGW || info.defaultGW,
				}
			} else {
				records[address] = info
			}
		}
		addresses = addresses[:0]
		info = ndmInterface{record: info.record + 1}
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := scanner.Text()
		if ndmCLIError(line) {
			return nil
		}
		// Headers are unindented. Indented subrecords can also have their own
		// id fields, and the top-level alignment varies between interface types.
		if strings.HasPrefix(line, "Interface, name = ") {
			if single {
				if column != -1 || info.id != "" {
					return nil
				}
				continue
			}
			flush()
			column = -1
			continue
		}
		i := strings.IndexByte(line, ':')
		if i < 0 {
			continue
		}
		key := strings.TrimSpace(line[:i])
		if column == -1 {
			if key == "id" && i > 0 {
				info.id = strings.TrimSpace(line[i+1:])
				if !single && info.id != "" {
					if _, exists := idRecords[info.id]; exists {
						duplicateID = true
						idRecords[info.id] = -1
					} else {
						idRecords[info.id] = info.record
					}
				}
				column = i
			} else {
				column = -2
			}
			continue
		}
		if key == "id" && i == column {
			if single {
				return nil
			}
			// An unexpected record boundary must not mix fields from two links.
			addresses = addresses[:0]
			column = -2
			continue
		}
		if i != column {
			if single && inWireGuard && i > column && key == "server-owned" && strings.TrimSpace(line[i+1:]) == "" {
				info.vpnServer = true
			}
			continue
		}
		value := strings.TrimSpace(line[i+1:])
		if single {
			inWireGuard = key == "wireguard" && value == ""
		}
		switch key {
		case "address":
			address, err := netip.ParseAddr(value)
			if err != nil {
				prefix, _ := netip.ParsePrefix(value)
				address = prefix.Addr()
			}
			if address.Is4() && !address.IsUnspecified() && !address.IsLoopback() && !slices.Contains(addresses, address) {
				addresses = append(addresses, address)
			}
		case "system-name":
			if info.systemName == "" {
				info.systemName = value
			} else if info.systemName != value {
				info.systemName = " " // Conflicting names must not match a kernel link.
			}
		case "description":
			info.label = ""
			if len(value) <= 253 && strings.IndexFunc(value, unicode.IsControl) < 0 {
				info.label = value
			}
		case "type":
			info.wireguard = strings.EqualFold(value, "Wireguard")
		case "defaultgw":
			info.defaultGW = value == "yes"
		}
	}
	if scanner.Err() != nil {
		return nil
	}
	flush()
	if duplicateID {
		for addr, entry := range records {
			if idRecords[entry.id] == -1 {
				entry.id = ""
				records[addr] = entry
			}
		}
	}
	return records
}

// The KeeneticOS 5.0 CLI guide §2.2 shows a Configurator error[code]: message
// status outside the data fields. A complete-looking record can precede it.
func ndmCLIError(line string) bool {
	line = strings.TrimSpace(line)
	origin, rest, found := strings.Cut(line, " ")
	return found && !strings.HasSuffix(origin, ":") && strings.HasPrefix(strings.TrimLeft(rest, " \t"), "error[") ||
		strings.HasPrefix(line, "Error:") || strings.HasPrefix(line, "Command not found:") ||
		strings.HasPrefix(line, "Core::Configurator: not found:")
}

// The KeeneticOS 5.0 KN-3610 CLI guide §3.173.128 and 5.1 KN-3013 guide §3.154.112
// show a WireGuard server ID and local address. The reported peer endpoints
// are transport addresses, not VPN client addresses. No client IP is inferred.
func markNDMWireGuardServer(ndm map[netip.Addr]ndmInterface, raw []byte) {
	server := parseNDMInterfaces(raw, true)
	if len(server) != 1 {
		return
	}
	for addr, entry := range server {
		info := ndm[addr]
		if !entry.wireguard || !entry.vpnServer || !info.wireguard || info.record <= 0 || entry.id == "" || entry.id != info.id {
			return
		}
		info.vpnServer = true
		ndm[addr] = info
	}
}

type kernelInterface struct {
	name    string
	kind    string
	master  int
	aliases []string
}

type interfaceTopology struct {
	links       map[int]kernelInterface
	ipv4Addrs   map[int][]interfaceAddress
	defaults    map[int]bool // includes default routes in policy tables
	routesKnown bool         // both dumps succeeded; absence is usable evidence
}

type interfaceAddress struct {
	prefix       netip.Prefix // retains the local address, not the masked network
	usableSubnet bool
}

type ndmMatch struct {
	info          ndmInterface
	label         string
	labelConflict bool
	blockLAN      bool
}

// interfaceInventory enriches kernel names only when the same IPv4 address
// identifies exactly one NDM record and one kernel link. Ambiguous or missing
// metadata never hides a device, changes its name, or invents a binding.
func interfaceInventory(links []net.Interface, topology interfaceTopology, ndm map[netip.Addr]ndmInterface, lan model.LAN, fallbackAddrs func(*net.Interface) ([]net.Addr, error)) []routerInterface {
	result := make([]routerInterface, 0, len(links))
	var owners map[netip.Addr]string
	var matches map[string]ndmMatch
	needNDM := len(ndm) > 0
	complete := needNDM
	if needNDM {
		owners = make(map[netip.Addr]string)
		matches = make(map[string]ndmMatch)
	}
	tunnelBridges := tunnelOnlyBridges(topology.links)
	for i := range links {
		link := &links[i]
		loopback := link.Flags&net.FlagLoopback != 0
		if loopback && !needNDM {
			continue
		}
		row := routerInterface{Name: link.Name, Up: link.Flags&net.FlagUp != 0}
		var ips []interfaceAddress
		if topology.ipv4Addrs != nil && topology.links[link.Index].name == link.Name {
			ips = topology.ipv4Addrs[link.Index]
		} else if needNDM {
			// The fallback may give the local host the peer's prefix length.
			// Use only exact local addresses for NDM matching, not subnets.
			fallback, err := fallbackAddrs(link)
			if err != nil {
				complete = false
			} else {
				for _, raw := range fallback {
					if ip, ok := raw.(*net.IPNet); ok {
						if prefix := ipv4InterfacePrefix(ip); prefix.IsValid() {
							ips = append(ips, interfaceAddress{prefix: prefix})
						}
					}
				}
			}
		}
		var subnets []netip.Prefix
		blockLAN := false
		for _, ip := range ips {
			addr := ip.prefix.Addr()
			if info := ndm[addr]; info.record != 0 {
				if info.systemName == "" || info.systemName == link.Name {
					blockLAN = blockLAN || info.wireguard || info.defaultGW
				}
				if owner, found := owners[addr]; found && owner != link.Name {
					owners[addr] = ""
				} else {
					owners[addr] = link.Name
				}
			}
			if !loopback && ip.usableSubnet {
				if p := usableInterfacePrefix(addr, ip.prefix.Bits()); p.IsValid() {
					subnets = append(subnets, p)
				}
			}
		}
		if blockLAN {
			matches[link.Name] = ndmMatch{blockLAN: true}
		}
		if loopback {
			continue
		}
		slices.SortFunc(subnets, func(a, b netip.Prefix) int {
			if cmpAddr := a.Addr().Compare(b.Addr()); cmpAddr != 0 {
				return cmpAddr
			}
			return cmp.Compare(a.Bits(), b.Bits())
		})
		if subnets = slices.Compact(subnets); len(subnets) > 0 {
			row.IPv4Subnets = make([]string, len(subnets))
			for i, prefix := range subnets {
				row.IPv4Subnets[i] = prefix.String()
			}
		}
		result = append(result, row)
	}
	if complete {
		var serverOwner string
		var serverRecord int
		for addr, name := range owners {
			info := ndm[addr]
			if name == "" || info.record <= 0 || info.systemName != "" && info.systemName != name {
				continue
			}
			match := matches[name]
			if info.vpnServer {
				// Secondary addresses still count against a match even if NDM
				// reported them on more than one interface.
				if !slices.ContainsFunc(info.assignedAddrs, func(addr netip.Addr) bool {
					owner, seen := owners[addr]
					return seen && owner != name
				}) {
					serverOwner, serverRecord = name, info.record
				}
				info.vpnServer = false
			}
			if info.label != "" && info.systemName == "" {
				switch {
				case match.label == "" && !match.labelConflict:
					match.label = info.label
				case match.label != info.label:
					match.label, match.labelConflict = "", true
				}
			}
			if match.info.record != 0 && match.info.record != info.record {
				// Do not combine role evidence from two records matched to
				// one link; their display labels can still agree.
				match.info = ndmInterface{record: -1}
			} else {
				match.info = info
			}
			matches[name] = match
		}
		if serverOwner != "" {
			match := matches[serverOwner]
			if match.info.record == serverRecord {
				match.info.vpnServer = true
				matches[serverOwner] = match
			}
		}
	}
	j := 0
	for _, raw := range links {
		if raw.Flags&net.FlagLoopback != 0 {
			continue
		}
		row := &result[j]
		j++
		link := topology.links[raw.Index]
		if link.name != raw.Name {
			link = kernelInterface{}
		}
		match := matches[raw.Name]
		row.Label = match.label
		blockLAN := match.blockLAN || tunnelBridges[raw.Index]
		classifyInterface(row, link, match.info, lan, topology.routesKnown, link.name != "" && topology.defaults[raw.Index], blockLAN)
	}
	slices.SortFunc(result, func(a, b routerInterface) int { return strings.Compare(a.Name, b.Name) })
	return result
}

func classifyInterface(row *routerInterface, link kernelInterface, ndm ndmInterface, lan model.LAN, routesKnown, defaultRoute, blockLAN bool) {
	row.Kind = link.kind
	if row.Kind == "" && ndm.wireguard {
		row.Kind = "wireguard"
	}
	switch {
	case lan.IsWAN(row.Name):
		row.Role = "wan"
	case ndm.vpnServer:
		if row.Kind == "wireguard" && link.master == 0 {
			row.Role = "vpn-server"
		}
	case isVPNTunnelKind(row.Kind):
		// Neither the kernel kind nor NDM's Wireguard type says which way
		// traffic goes. Explicitly enrolled ingress isn't an outbound suggestion.
		if link.master == 0 && row.Name != lan.Interface && !slices.Contains(lan.AdditionalInterfaces, row.Name) {
			row.Role = "vpn-candidate"
		}
	case ndm.wireguard:
		// Contradictory evidence is not a safe LAN suggestion.
	default:
		switch row.Kind {
		case "ether", "bridge", "vlan", "bond":
			switch {
			case defaultRoute || ndm.defaultGW:
				row.Role = "wan"
			case routesKnown && !blockLAN && link.master == 0 && (row.Kind == "bridge" || row.Name == lan.Interface):
				row.Role = "lan"
			}
		}
	}
}

func isVPNTunnelKind(kind string) bool {
	return kind == "wireguard" || kind == "tun" || kind == "tap" || kind == "tuntap"
}

// interfaceUplinkWarnings projects WAN, firmware and default-route hints onto
// connected master/port families. It does not establish who uses the routes.
func interfaceUplinkWarnings(links []net.Interface, topology interfaceTopology, lan model.LAN, detected map[string]string) (warnings, manualWAN map[string]string, aliases map[string]bool) {
	names := make(map[int]string, len(links))
	manualWAN = make(map[string]string)
	aliases = make(map[string]bool)
	for _, link := range links {
		info := topology.links[link.Index]
		if info.name != link.Name {
			continue // Do not attribute an old kernel index to a replacement device.
		}
		names[link.Index] = link.Name
		for _, alias := range info.aliases {
			if lan.IsWAN(alias) {
				manualWAN[link.Name] = fmt.Sprintf("matches configured WAN alternative name %q", alias)
				aliases[alias] = true
			}
		}
		if lan.IsWAN(link.Name) {
			manualWAN[link.Name] = "configured WAN interface"
		}
	}
	neighbors := make(map[string][]string)
	for _, link := range links {
		name, master := names[link.Index], names[topology.links[link.Index].master]
		if name != "" && master != "" {
			neighbors[name] = append(neighbors[name], master)
			neighbors[master] = append(neighbors[master], name)
		}
	}
	// Keep manual exclusions distinct after propagation: these disqualify DNS
	// carriers too, while independently discovered uplink evidence does not.
	extendUplinkWarnings(manualWAN, neighbors)
	warnings = make(map[string]string, len(detected)+len(manualWAN))
	maps.Copy(warnings, detected)
	maps.Copy(warnings, manualWAN)
	for _, link := range links {
		// An independent WireGuard link can legitimately use a default route
		// for its DNS connection. The inventory already classifies standalone
		// default routes; here the route warns about a whole master/port family.
		if name := names[link.Index]; len(neighbors[name]) > 0 && topology.defaults[link.Index] && warnings[name] == "" {
			warnings[name] = "carries a default route"
		}
	}
	extendUplinkWarnings(warnings, neighbors)
	return warnings, manualWAN, aliases
}

func extendUplinkWarnings(warnings map[string]string, neighbors map[string][]string) {
	for _, name := range slices.Sorted(maps.Keys(warnings)) {
		reason := fmt.Sprintf("shares a master or port with %q: %s", name, warnings[name])
		queue := []string{name}
		for len(queue) > 0 {
			at := queue[0]
			queue = queue[1:]
			for _, neighbor := range neighbors[at] {
				if warnings[neighbor] == "" {
					warnings[neighbor] = reason
					queue = append(queue, neighbor)
				}
			}
		}
	}
}

// A bridge is a tunnel endpoint only when it has at least one port and all its
// ports are known tunnels. Ordinary mixed-access bridges remain eligible.
func tunnelOnlyBridges(links map[int]kernelInterface) map[int]bool {
	var bridges map[int]bool
	for _, member := range links {
		if member.master <= 0 || links[member.master].kind != "bridge" {
			continue
		}
		if onlyTunnels, seen := bridges[member.master]; !seen || onlyTunnels {
			if bridges == nil {
				bridges = make(map[int]bool)
			}
			bridges[member.master] = isVPNTunnelKind(member.kind)
		}
	}
	return bridges
}

func ipv4InterfacePrefix(ip *net.IPNet) netip.Prefix {
	if ip == nil {
		return netip.Prefix{}
	}
	bits, size := ip.Mask.Size()
	addr, _ := netip.AddrFromSlice(ip.IP)
	if addr = addr.Unmap(); size != 32 || !addr.Is4() {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(addr, bits)
}

var unusableInterfaceRanges = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func usableInterfacePrefix(addr netip.Addr, bits int) netip.Prefix {
	if bits == 0 || !addr.Is4() || !addr.IsGlobalUnicast() {
		return netip.Prefix{}
	}
	prefix := netip.PrefixFrom(addr, bits).Masked()
	for _, excluded := range unusableInterfaceRanges {
		if prefix.Overlaps(excluded) {
			return netip.Prefix{}
		}
	}
	return prefix
}
