package model

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWANInterfaces(t *testing.T) {
	for _, tc := range []struct {
		name string
		lan  LAN
		want []string
	}{
		{"unset", LAN{}, nil},
		{"legacy", LAN{WAN: "eth+"}, []string{"eth+"}},
		{"combined", LAN{WAN: "eth3", AdditionalWANs: []string{"ppp0", "eth4"}}, []string{"eth3", "ppp0", "eth4"}},
		{"extra only", LAN{AdditionalWANs: []string{"ppp0"}}, []string{"ppp0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.lan.WANInterfaces()
			require.Equal(t, tc.want, got)
			for i, name := range tc.want {
				assert.True(t, tc.lan.IsWAN(name), "missing WAN %q", name)
				got[i] = "changed"
			}
			require.False(t, tc.lan.IsWAN(""), "unexpected WAN matched or returned list changed the configuration")
			require.False(t, tc.lan.IsWAN("PPP0"), "unexpected WAN matched or returned list changed the configuration")
			require.False(t, tc.lan.IsWAN("changed"), "unexpected WAN matched or returned list changed the configuration")
		})
	}
	require.False(t, (LAN{WAN: "eth+"}).IsWAN("eth3"), "legacy scalar must not match as a wildcard")
}

func TestWANValidation(t *testing.T) {
	for _, tc := range []struct{ name, fields, want string }{
		{"unset", "{}", ""},
		{"legacy scalar", "{wan: eth3}", ""},
		{"extra only", `{wan: "", additional_wans: [ppp0, "123"]}`, ""},
		{"loopback ingress", "{interface: lo, additional_wans: [ppp0]}", ""},
		{"legacy wildcard-like scalar", `{wan: "eth+"}`, ""},
		{"legacy scalar with spaces", `{wan: " eth+ "}`, ""},
		{"legacy loopback", "{wan: lo}", ""},
		{"128-byte legacy scalar", "{wan: " + strings.Repeat("a", 128) + "}", ""},
		{"15-byte ingress", "{interface: " + strings.Repeat("a", 15) + "}", ""},
		{"16-byte ingress", "{interface: " + strings.Repeat("a", 16) + "}", "lan.interface"},
		{"16-byte WAN alternate name", "{additional_wans: [" + strings.Repeat("a", 16) + "]}", ""},
		{"127-byte WAN alternate name", "{additional_wans: [" + strings.Repeat("a", 127) + "]}", ""},
		{"128-byte WAN alternate name", "{additional_wans: [" + strings.Repeat("a", 128) + "]}", "lan.additional_wans[0]"},
		{"127-byte WAN wildcard", "{additional_wans: [" + strings.Repeat("a", 126) + "+]}", "lan.additional_wans[0]"},
		{"no list", "{additional_wans: eth3}", "lan.additional_wans"},
		{"non-string", "{additional_wans: [123]}", "lan.additional_wans[0]"},
		{"null member", "{additional_wans: [ppp0, null]}", "lan.additional_wans[1]"},
		{"empty member", `{additional_wans: [""]}`, "lan.additional_wans[0]"},
		{"wildcard member", `{additional_wans: ["eth+"]}`, "lan.additional_wans[0]"},
		{"spaces", `{additional_wans: [" eth3"]}`, "lan.additional_wans[0]"},
		{"loopback member", "{additional_wans: [lo]}", "lan.additional_wans[0]"},
		{"repeated primary", "{wan: ppp0, additional_wans: [ppp0]}", "lan.additional_wans[0]: duplicate"},
		{"repeated member", "{additional_wans: [ppp0, ppp0]}", "lan.additional_wans[1]: duplicate"},
		{"primary ingress overlap", "{additional_wans: [br0]}", "lan.interface: cannot use"},
		{"extra ingress overlap", "{additional_interfaces: [br1], additional_wans: [br1]}", "lan.additional_interfaces[0]: cannot use"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte("lan: " + tc.fields))
			if tc.want == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.want)
			}
		})
	}
}

func TestDNSRouterCarrierRejectsAdditionalWAN(t *testing.T) {
	const raw = `
lan:
  additional_wans: [ppp0]
dns:
  route: connection
  connection: carrier
  upstreams: ["https://192.0.2.53/dns-query"]
connections:
  - id: carrier
    type: singbox
    outbound: {type: direct, bind_interface: wg-router}
`
	_, err := Parse([]byte(raw))
	require.NoError(t, err, "separate router carrier should be allowed")
	_, err = Parse([]byte(strings.Replace(raw, "wg-router", "ppp0", 1)))
	require.ErrorContains(t, err, `dns.connection: interface "ppp0" is configured as LAN or WAN`, "configured backup WAN accepted as DNS carrier")
}
