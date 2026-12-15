package model

import (
	"slices"
	"strings"
	"testing"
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
			if !slices.Equal(got, tc.want) {
				t.Fatalf("WAN interfaces = %q, want %q", got, tc.want)
			}
			for i, name := range tc.want {
				if !tc.lan.IsWAN(name) {
					t.Errorf("missing WAN %q", name)
				}
				got[i] = "changed"
			}
			if tc.lan.IsWAN("") || tc.lan.IsWAN("PPP0") || tc.lan.IsWAN("changed") {
				t.Fatal("unexpected WAN matched or returned list changed the configuration")
			}
		})
	}
	if (LAN{WAN: "eth+"}).IsWAN("eth3") {
		t.Fatal("legacy scalar must not match as a wildcard")
	}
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
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error for %s, got %v", tc.want, err)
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
	if _, err := Parse([]byte(raw)); err != nil {
		t.Fatalf("separate router carrier should be allowed: %v", err)
	}
	_, err := Parse([]byte(strings.Replace(raw, "wg-router", "ppp0", 1)))
	if err == nil || !strings.Contains(err.Error(), "dns.connection: interface \"ppp0\" is configured as LAN or WAN") {
		t.Fatalf("configured backup WAN accepted as DNS carrier: %v", err)
	}
}
