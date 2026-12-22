package ndms

import (
	"bufio"
	"bytes"
	"net/netip"
	"slices"
	"strings"
	"unicode"
)

// Interface holds parsed top-level metadata for one NDMS interface record.
// Record > 0 identifies a unique parsed record; Record == -1 marks an IPv4
// address shared across multiple NDMS interface records.
type Interface struct {
	Record        int
	ID            string
	SystemName    string
	Label         string
	WireGuard     bool
	DefaultGW     bool
	VPNServer     bool
	AssignedAddrs []netip.Addr // includes any shared addresses omitted from positive matches
}

// ParseInterfaces parses top-level fields from `ndmc -c "show interface"` output,
// ignoring nested peer or link records. Keenetic interface IDs are not Linux
// device names, and duplicate addresses across NDM records cannot identify a
// single link even if only one record carries a label.
func ParseInterfaces(raw []byte) map[netip.Addr]Interface {
	return parseInterfaces(raw, false)
}

// ParseWireGuardServer parses a single interface report from
// `ndmc -c "show wireguard-server"`, which may omit the record header line.
func ParseWireGuardServer(raw []byte) map[netip.Addr]Interface {
	return parseInterfaces(raw, true)
}

// MarkWireGuardServer enriches an existing ParseInterfaces result with the
// VPNServer flag when raw describes one server-owned WireGuard interface whose
// ID and address uniquely match an entry in interfaces.
// The KeeneticOS 5.0 KN-3610 CLI guide section 3.173.128 and 5.1 KN-3013 guide
// section 3.154.112 report a WireGuard server ID and local address; peer
// endpoints are transport addresses and no client IP is inferred.
func MarkWireGuardServer(interfaces map[netip.Addr]Interface, raw []byte) {
	server := ParseWireGuardServer(raw)
	if len(server) != 1 {
		return
	}
	for addr, entry := range server {
		info := interfaces[addr]
		if !entry.WireGuard || !entry.VPNServer || !info.WireGuard || info.Record <= 0 || entry.ID == "" || entry.ID != info.ID {
			return
		}
		info.VPNServer = true
		interfaces[addr] = info
	}
}

// IsCLIError reports whether an NDMS CLI output line carries a configurator or
// command status error outside data fields.
func IsCLIError(line string) bool {
	line = strings.TrimSpace(line)
	origin, rest, found := strings.Cut(line, " ")
	return found && !strings.HasSuffix(origin, ":") && strings.HasPrefix(strings.TrimLeft(rest, " \t"), "error[") ||
		strings.HasPrefix(line, "Error:") || strings.HasPrefix(line, "Command not found:") ||
		strings.HasPrefix(line, "Core::Configurator: not found:")
}

const (
	outsideRecord = -2
	awaitingID    = -1
)

// interfaceParser keeps the current record separate from address matches
// already emitted. The colon position of the first id field sets alignment.
type interfaceParser struct {
	records      map[netip.Addr]Interface
	idUses       map[string]int
	info         Interface
	addresses    []netip.Addr
	column       int
	single       bool
	inWireGuard  bool
	sawProxyType bool
	sawOtherType bool
}

func parseInterfaces(raw []byte, single bool) map[netip.Addr]Interface {
	if len(raw) == 0 {
		return nil
	}
	p := interfaceParser{records: make(map[netip.Addr]Interface), column: outsideRecord, single: single}
	if single {
		// The dedicated server command can return a single unheaded record.
		p.info.Record, p.column = 1, awaitingID
	} else {
		p.idUses = make(map[string]int)
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := scanner.Text()
		if IsCLIError(line) || !p.readLine(line) {
			return nil
		}
	}
	if scanner.Err() != nil {
		return nil
	}
	p.flush()
	for addr, entry := range p.records {
		if p.idUses[entry.ID] > 1 {
			entry.ID = ""
			p.records[addr] = entry
		}
	}
	return p.records
}

// readLine returns false when the dedicated server reply cannot be a single record.
func (p *interfaceParser) readLine(line string) bool {
	if strings.HasPrefix(line, "Interface, name = ") {
		return p.startRecord()
	}
	i := strings.IndexByte(line, ':')
	if i < 0 {
		return true
	}
	key := strings.TrimSpace(line[:i])
	value := line[i+1:]
	switch {
	case p.column == awaitingID:
		p.readID(key, value, i)
	case i == p.column:
		return p.readField(key, strings.TrimSpace(value))
	case p.inWireGuard && i > p.column && key == "server-owned" && strings.TrimSpace(value) == "":
		p.info.VPNServer = true
	}
	return true
}

func (p *interfaceParser) startRecord() bool {
	if p.single {
		return p.column == awaitingID
	}
	p.flush()
	p.column = awaitingID
	return true
}

func (p *interfaceParser) readID(key, value string, column int) {
	p.column = outsideRecord
	if key != "id" {
		return
	}
	p.column = column
	p.info.ID = strings.TrimSpace(value)
	// Count IDs at the header, even if the record never yields an address.
	if !p.single && p.info.ID != "" {
		p.idUses[p.info.ID]++
	}
}

func (p *interfaceParser) readField(key, value string) bool {
	p.inWireGuard = p.single && key == "wireguard" && value == ""
	switch key {
	case "id":
		return p.discardRecord()
	case "address":
		p.readAddress(value)
	case "system-name":
		p.info.SystemName = mergeSystemName(p.info.SystemName, value)
	case "description":
		p.info.Label = sanitizeLabel(value)
	case "type":
		p.info.WireGuard = strings.EqualFold(value, "Wireguard")
		if strings.EqualFold(value, "Proxy") {
			p.sawProxyType = true
		} else {
			p.sawOtherType = true
		}
	case "defaultgw":
		p.info.DefaultGW = value == "yes"
	}
	return true
}

// A second aligned id is a bad boundary, not a continuation of this record.
func (p *interfaceParser) discardRecord() bool {
	if p.single {
		return false
	}
	p.addresses = p.addresses[:0]
	p.sawProxyType = false
	p.sawOtherType = false
	p.column = outsideRecord
	return true
}

func (p *interfaceParser) readAddress(value string) {
	address, err := netip.ParseAddr(value)
	if err != nil {
		prefix, _ := netip.ParsePrefix(value)
		address = prefix.Addr()
	}
	if address.Is4() && !address.IsUnspecified() && !address.IsLoopback() && !slices.Contains(p.addresses, address) {
		p.addresses = append(p.addresses, address)
	}
}

func mergeSystemName(previous, value string) string {
	if previous != "" && previous != value {
		return " " // Conflicting names must not match a kernel link.
	}
	return value
}

func sanitizeLabel(value string) string {
	if len(value) > 253 || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return ""
	}
	return value
}

func (p *interfaceParser) flush() {
	// KeeneticOS type: Proxy records report the upstream proxy server IP in
	// address:, not a local Linux interface address.
	if !(p.sawProxyType && !p.sawOtherType) {
		if !p.single && p.info.WireGuard && len(p.addresses) > 1 {
			p.info.AssignedAddrs = slices.Clone(p.addresses)
		}
		for _, address := range p.addresses {
			if previous, duplicate := p.records[address]; duplicate {
				// A shared address cannot identify a link, but it can still
				// provide conservative evidence of an uplink or VPN.
				p.records[address] = Interface{
					Record:    -1,
					WireGuard: previous.WireGuard || p.info.WireGuard,
					DefaultGW: previous.DefaultGW || p.info.DefaultGW,
				}
			} else {
				p.records[address] = p.info
			}
		}
	}
	p.addresses = p.addresses[:0]
	p.sawProxyType = false
	p.sawOtherType = false
	p.info = Interface{Record: p.info.Record + 1}
}
