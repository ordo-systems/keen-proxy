package wanroles

import (
	"bufio"
	"bytes"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

type interfaceRecord struct {
	id            string
	refs          []string
	systems       []string
	addrs         []netip.Addr
	members       []string
	label         string
	labelConflict bool
	reason        string
	conflicting   bool
}

// parseInterfaces reads only the fields at an interface's ID column, except
// for the structured member list. Nested peers and ports can repeat keys.
func parseInterfaces(raw []byte) []interfaceRecord {
	if !usableResponse(raw) {
		return nil
	}
	var records []interfaceRecord
	var current interfaceRecord
	const noRecord = -2
	column, memberColumn := noRecord, -1
	inBridge, pendingMember := false, false
	sawProxyType, sawOtherType := false, false
	flush := func() {
		if current.id != "" {
			// KeeneticOS type: Proxy records report the upstream proxy server IP
			// in address:, not a local Linux interface address.
			if sawProxyType && !sawOtherType && !current.conflicting {
				current.addrs = nil
			}
			records = append(records, current)
		}
		sawProxyType, sawOtherType = false, false
	}
	scan := bufio.NewScanner(bytes.NewReader(raw))
	for scan.Scan() {
		line := scan.Text()
		if header, ok := strings.CutPrefix(line, "Interface, name = "); ok {
			flush()
			current = interfaceRecord{refs: appendReference(nil, strings.TrimSuffix(strings.TrimSpace(header), ":"))}
			column, memberColumn = -1, -1
			inBridge, pendingMember = false, false
			continue
		}
		key, value, i := cliField(line)
		if column < 0 {
			if column == -1 && i > 0 && key == "id" && validReference(value) {
				current.id = value
				current.refs = append(current.refs, value)
				column = i
			}
			continue
		}
		pending := pendingMember
		pendingMember = false
		if i < 0 {
			if pending && strings.HasPrefix(line, " ") {
				current.members = appendReference(current.members, strings.TrimSpace(line))
			}
			continue
		}
		if memberColumn >= 0 && i > memberColumn && (key == "interface" || strings.HasPrefix(key, "interface, link = ")) {
			current.members = appendReference(current.members, value)
			pendingMember = value == ""
			continue
		}
		if i <= memberColumn {
			memberColumn = -1
		}
		if i > column && inBridge && key == "members" && value == "" {
			memberColumn = i
		}
		if i != column {
			continue
		}
		inBridge = key == "bridge" && value == ""
		switch key {
		case "id":
			current.conflicting = current.conflicting || value != current.id
			current.refs = appendReference(current.refs, value)
		case "interface-name":
			current.refs = appendReference(current.refs, value)
		case "system-name":
			current.systems = appendReference(current.systems, value)
			current.refs = appendReference(current.refs, value)
		case "address":
			if ip := parseIPv4(value); ip.IsValid() {
				current.addrs = append(current.addrs, ip)
			}
		case "type":
			if strings.EqualFold(value, "Proxy") {
				sawProxyType = true
			} else {
				sawOtherType = true
			}
		case "description":
			if len(value) <= 253 && strings.IndexFunc(value, unicode.IsControl) < 0 {
				current.labelConflict = current.labelConflict || current.label != "" && current.label != value
				current.label = value
			}
		case "global", "defaultgw", "backup":
			if value == "yes" {
				current.reason = "Keenetic WAN role"
			}
		case "members":
			if value == "" {
				memberColumn = i
			}
		}
	}
	if scan.Err() != nil {
		return nil
	}
	flush()
	return records
}

// parsePolicyEgress ignores connected routes, which are copied into policies
// even for ordinary LANs (KeeneticOS 5.0 CLI guide §3.153.57).
func parsePolicyEgress(raw []byte) []string {
	if !usableResponse(raw) {
		return nil
	}
	var out, refs []string
	var destination, defaultRoute, viaGateway, inPolicy bool
	routeColumn, fieldColumn := -1, -1
	flush := func() {
		if destination && (defaultRoute || viaGateway) {
			out = append(out, refs...)
		}
		refs = refs[:0]
		routeColumn, fieldColumn = -1, -1
		destination, defaultRoute, viaGateway = false, false, false
	}
	scan := bufio.NewScanner(bytes.NewReader(raw))
	for scan.Scan() {
		line := scan.Text()
		if text := strings.TrimSpace(line); strings.HasPrefix(text, "policy, name = ") && strings.HasSuffix(text, ":") {
			flush()
			inPolicy = true
			continue
		}
		key, value, i := cliField(line)
		if !inPolicy || i < 0 {
			continue
		}
		if i <= routeColumn {
			flush()
		}
		if routeColumn < 0 {
			if key == "route" && value == "" {
				routeColumn = i
			}
			continue
		}
		if fieldColumn >= 0 && i != fieldColumn {
			continue
		}
		fieldColumn = i
		switch key {
		case "destination":
			if prefix, err := netip.ParsePrefix(value); err == nil {
				destination = true
				defaultRoute = defaultRoute || prefix.Bits() == 0 && prefix.Addr().IsUnspecified()
			}
		case "gateway":
			if gateway, err := netip.ParseAddr(value); err == nil {
				viaGateway = viaGateway || !gateway.IsUnspecified()
			}
		case "interface":
			refs = appendReference(refs, value)
		}
	}
	if scan.Err() != nil {
		return nil
	}
	flush()
	return out
}

func cliField(line string) (key, value string, column int) {
	before, after, ok := strings.Cut(line, ":")
	if !ok {
		return "", "", -1
	}
	return strings.TrimSpace(before), strings.TrimSpace(after), len(before)
}

func usableResponse(raw []byte) bool {
	if len(raw) == 0 || len(raw) > maxOutput || !utf8.Valid(raw) {
		return false
	}
	for line := range bytes.Lines(raw) {
		line := bytes.TrimSpace(line)
		// Stock CLI can report a recognized Configurator error after data.
		origin, rest, found := bytes.Cut(line, []byte(" "))
		if found && !bytes.HasSuffix(origin, []byte(":")) && bytes.HasPrefix(bytes.TrimLeft(rest, " \t"), []byte("error[")) ||
			bytes.HasPrefix(line, []byte("Error:")) || bytes.HasPrefix(line, []byte("Command not found:")) ||
			bytes.HasPrefix(line, []byte("Core::Configurator: not found:")) {
			return false
		}
	}
	return true
}

func appendReference(refs []string, name string) []string {
	if validReference(name) {
		return append(refs, name)
	}
	return refs
}

func validReference(name string) bool {
	return name != "" && len(name) <= 253 && strings.IndexFunc(name, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) < 0
}

func parseIPv4(value string) netip.Addr {
	ip, err := netip.ParseAddr(value)
	if err != nil {
		prefix, _ := netip.ParsePrefix(value)
		ip = prefix.Addr()
	}
	if usableIPv4(ip) {
		return ip
	}
	return netip.Addr{}
}

func usableIPv4(ip netip.Addr) bool {
	return ip.Is4() && !ip.IsUnspecified() && !ip.IsLoopback()
}
