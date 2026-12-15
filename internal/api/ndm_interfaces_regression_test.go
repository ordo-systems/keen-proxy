package api

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestParseNDMInterfacesInventoryPrecedence(t *testing.T) {
	const raw = `id: unheaded
address: 192.0.2.1
Interface, name = invalid
      description: field before id
               id: ignored
          address: 192.0.2.2
Interface, name = tunnel
               id: repeated
      system-name: wg0
      system-name: wg0
             type: wIREgUARD
        defaultgw: no
      description: Tunnel: primary
          address: 192.0.2.8/24
          address: 192.0.2.4
          address: 192.0.2.8
        wireguard:
                        id: nested
                   address: 192.0.2.3
              server-owned:
Interface, name = shared
             id: other
           type: Ethernet
      defaultgw: yes
        address: 192.0.2.4
Interface, name = shared-again
             id: third
        address: 192.0.2.4
Interface, name = duplicate-id
             id: repeated
    system-name: lan0
    system-name: lan1
    system-name: lan0
    description: discarded
    description: ` + "\x07" + `rejected
           type: Wireguard
           type: Ethernet
      defaultgw: yes
      defaultgw: YES
        address: 0.0.0.0/0
        address: 127.23.1.2/24
        address: 2001:db8::1
        address: ::ffff:192.0.2.10
        address: 192.0.2.11/33
        address: invalid
        address: 192.0.2.6
        address: 192.0.2.7
`
	first := netip.MustParseAddr("192.0.2.8")
	shared := netip.MustParseAddr("192.0.2.4")
	conflict := ndmInterface{record: 5, systemName: " "}
	assertNDMInterfaceParse(t, raw, false, map[netip.Addr]ndmInterface{
		first:                            {record: 2, systemName: "wg0", label: "Tunnel: primary", wireguard: true, assignedAddrs: []netip.Addr{first, shared}},
		shared:                           {record: -1, wireguard: true, defaultGW: true},
		netip.MustParseAddr("192.0.2.6"): conflict,
		netip.MustParseAddr("192.0.2.7"): conflict,
	})
}

func TestParseNDMInterfacesMalformedRecordBoundary(t *testing.T) {
	raw := `Interface, name = broken
               id: reused
          address: 192.0.2.1
               id: unexpected
          address: 192.0.2.2
Interface, name = intact
               id: reused
      description: valid
      description: ` + strings.Repeat("x", 254) + `
          address: 192.0.2.3
Interface, name = final
               id: final
             type: Wireguard
      description: ` + strings.Repeat("y", 253) + `
          address: 192.0.2.4`
	assertNDMInterfaceParse(t, raw, false, map[netip.Addr]ndmInterface{
		netip.MustParseAddr("192.0.2.3"): {record: 2},
		netip.MustParseAddr("192.0.2.4"): {record: 3, id: "final", label: strings.Repeat("y", 253), wireguard: true},
	})
}

func TestParseNDMInterfacesSingleRecord(t *testing.T) {
	const header = "Interface, name = tunnel\n"
	// Field names are right-aligned; every top-level colon is at index 12.
	const base = "          id: tunnel\n        type: Wireguard\n     address: 192.0.2.5/24\n"
	const section = "   wireguard:\n"
	const marker = "                server-owned:\n"
	const secondary = "     address: 192.0.2.6\n"
	for _, tc := range []struct {
		name, raw      string
		discard, owned bool
		hasSecondary   bool
	}{
		{name: "unheaded", raw: base + section + marker, owned: true},
		{name: "single report omits address group", raw: base + secondary + section + marker, owned: true, hasSecondary: true},
		{name: "headers tolerated before id", raw: header + header + base + section + marker + "   defaultgw: no\n", owned: true},
		{name: "heading after fields discards report", raw: base + section + marker + header, discard: true},
		{name: "duplicate id discards report", raw: base + "          id: tunnel\n", discard: true},
		{name: "marker before section", raw: base + marker + section},
		{name: "marker after intervening top-level field", raw: base + section + " description:\n" + marker},
		{name: "scalar wireguard section", raw: base + "   wireguard: enabled\n" + marker},
		{name: "scalar marker", raw: base + section + "                server-owned: yes\n"},
		{name: "marker at top-level column", raw: base + section + "server-owned:\n"},
		{name: "misaligned id and subsequent heading", raw: "id: tunnel\n" + header + base, discard: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want map[netip.Addr]ndmInterface
			if !tc.discard {
				entry := ndmInterface{record: 1, id: "tunnel", wireguard: true, vpnServer: tc.owned}
				want = map[netip.Addr]ndmInterface{
					netip.MustParseAddr("192.0.2.5"): entry,
				}
				if tc.hasSecondary {
					want[netip.MustParseAddr("192.0.2.6")] = entry
				}
			}
			assertNDMInterfaceParse(t, tc.raw, true, want)
		})
	}
}

func TestParseNDMInterfacesUnavailableOrMalformedReply(t *testing.T) {
	const head = "Interface, name = lan\n      id: lan\n address: 192.0.2.9\n"
	for _, tc := range []struct {
		name, raw string
		want      map[netip.Addr]ndmInterface
	}{
		{name: "empty"},
		{name: "nonempty without records", raw: "ignored\n", want: map[netip.Addr]ndmInterface{}},
		{name: "configurator status after data", raw: head + "  Configurator   error[123]: failed\n"},
		{name: "error status after data", raw: head + "Error: unavailable\n"},
		{name: "unsupported command", raw: head + "Command not found: show interface\n"},
		{name: "configurator command missing", raw: head + "Core::Configurator: not found: show interface\n"},
		{name: "oversized line after data", raw: head + head + strings.Repeat("x", 64*1024)},
		{
			name: "error-like field value is data",
			raw:  "Interface, name = lan\n         id: lan\n    address: 192.0.2.9\ndescription: error[123]: example\n",
			want: map[netip.Addr]ndmInterface{
				netip.MustParseAddr("192.0.2.9"): {record: 1, id: "lan", label: "error[123]: example"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertNDMInterfaceParse(t, tc.raw, false, tc.want)
		})
	}
}

func assertNDMInterfaceParse(t *testing.T, raw string, single bool, want map[netip.Addr]ndmInterface) {
	t.Helper()
	if got := parseNDMInterfaces([]byte(raw), single); !reflect.DeepEqual(got, want) {
		t.Errorf("parsed interfaces = %+v, want %+v", got, want)
	}
}
