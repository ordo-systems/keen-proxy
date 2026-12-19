package netfilter

import (
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"testing"
)

func TestNFTRuleJSON(t *testing.T) {
	for _, tc := range []struct {
		name, rule, want string
	}{
		{
			name: "empty",
			rule: " \t\n",
			want: `null`,
		},
		{
			name: "DNS redirect",
			rule: "iifname \"br-guest.30\"\tmeta l4proto { tcp,  udp } th dport 53 redirect to :1053",
			want: `[
				{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-guest.30"}},
				{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":["tcp","udp"]}}},
				{"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":53}},
				{"redirect":{"port":1053}}
			]`,
		},
		{
			name: "local and traffic exclusions",
			rule: "fib daddr type local ip saddr 192.0.2.17/32 ip daddr 198.51.100.0/24 udp dport { 53, 443 } return",
			want: `[
				{"match":{"op":"==","left":{"fib":{"result":"type","flags":["daddr"]}},"right":"local"}},
				{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"192.0.2.17"}},
				{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":{"prefix":{"addr":"198.51.100.0","len":24}}}},
				{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":{"set":[53,443]}}},
				{"return":null}
			]`,
		},
		{
			name: "plaintext DNS tuple exception",
			rule: "tcp dport 853 ct direction original ct status dnat ct original proto-dst 53 return",
			want: `[
				{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":853}},
				{"match":{"op":"==","left":{"ct":{"key":"direction"}},"right":"original"}},
				{"match":{"op":"in","left":{"ct":{"key":"status"}},"right":"dnat"}},
				{"match":{"op":"==","left":{"ct":{"key":"proto-dst","dir":"original"}},"right":53}},
				{"return":null}
			]`,
		},
		{
			name: "marked TPROXY",
			rule: "meta l4proto udp tproxy to 127.0.0.1:7902 meta mark set meta mark | 0x2400 accept",
			want: `[
				{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"udp"}},
				{"tproxy":{"addr":"127.0.0.1","port":7902}},
				{"mangle":{"key":{"meta":{"key":"mark"}},"value":{"|":[{"meta":{"key":"mark"}},9216]}}},
				{"accept":null}
			]`,
		},
		{
			name: "QUIC rejection",
			rule: "ip saddr 192.0.2.17 udp dport 443 reject with icmp type port-unreachable",
			want: `[
				{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"192.0.2.17"}},
				{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":443}},
				{"reject":{"type":"icmp","expr":"port-unreachable"}}
			]`,
		},
		{
			name: "port set without a verdict",
			rule: "ip daddr 192.0.2.17/24 udp dport { 53, 443 }",
			want: `[
				{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":{"prefix":{"addr":"192.0.2.17","len":24}}}},
				{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":{"set":[53,443]}}}
			]`,
		},
		{
			name: "protocol set without a verdict",
			rule: "meta l4proto { tcp, udp }",
			want: `[{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":["tcp","udp"]}}}]`,
		},
		{
			name: "existing decimal port fallback",
			rule: "udp dport unknown redirect to :65536",
			want: `[
				{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":0}},
				{"redirect":{"port":65535}}
			]`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want []nftExpr
			if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
				t.Fatal(err)
			}
			got, err := nftRuleJSON(tc.rule)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("nftRuleJSON(%q) = (%v, %v); want (%v, nil)", tc.rule, got, err, want)
			}
		})
	}
}

func TestNFTRuleJSONErrors(t *testing.T) {
	const unsupported = "unrecognized nft JSON: unsupported rendered rule clause "
	for _, tc := range []struct {
		name, rule, message string
		cause               error
	}{
		{"interface quoting", `ip saddr 192.0.2.17 iifname br0`, "invalid rendered nft interface: invalid syntax", strconv.ErrSyntax},
		{"endpoint before mark", "meta l4proto udp tproxy to invalid meta mark set meta mark | invalid accept", "invalid rendered nft tproxy endpoint: not an ip:port", nil},
		{"mark overflow", "tproxy to 127.0.0.1:7902 meta mark set meta mark | 0x100000000 accept", `invalid rendered nft tproxy mark: strconv.ParseUint: parsing "0x100000000": value out of range`, strconv.ErrRange},
		{"unknown after filter", "ct status dnat counter", unsupported + `"counter"`, errNFTUnsupportedOutput},
		{"short interface", "iifname", unsupported + `"iifname"`, errNFTUnsupportedOutput},
		{"short protocol", "meta l4proto", unsupported + `"meta"`, errNFTUnsupportedOutput},
		{"unknown IP field", "ip protocol 6", unsupported + `"ip"`, errNFTUnsupportedOutput},
		{"short destination port", "udp dport", unsupported + `"udp"`, errNFTUnsupportedOutput},
		{"short destination port set", "udp dport { 53, 443", unsupported + `"53,"`, errNFTUnsupportedOutput},
		{"short conntrack tuple", "ct original proto-dst", unsupported + `"ct"`, errNFTUnsupportedOutput},
		{"wrong conntrack field", "ct original proto-src 53", unsupported + `"ct"`, errNFTUnsupportedOutput},
		{"short FIB type", "fib daddr type", unsupported + `"fib"`, errNFTUnsupportedOutput},
		{"invalid FIB field", "fib saddr type local", unsupported + `"fib"`, errNFTUnsupportedOutput},
		{"redirect without colon", "redirect to 1053", unsupported + `"redirect"`, errNFTUnsupportedOutput},
		{"redirect not terminal", "redirect to :1053 return", unsupported + `"redirect"`, errNFTUnsupportedOutput},
		{"TPROXY without OR", "tproxy to 127.0.0.1:7902 meta mark set meta mark & 0x2400 accept", unsupported + `"tproxy"`, errNFTUnsupportedOutput},
		{"TPROXY not terminal", "tproxy to 127.0.0.1:7902 meta mark set meta mark | 0x2400 accept return", unsupported + `"tproxy"`, errNFTUnsupportedOutput},
		{"return not terminal", "return counter", unsupported + `"return"`, errNFTUnsupportedOutput},
		{"reject not terminal", "reject with icmp type port-unreachable counter", unsupported + `"reject"`, errNFTUnsupportedOutput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := nftRuleJSON(tc.rule)
			if got != nil || err == nil || err.Error() != tc.message || errors.Unwrap(err) == nil {
				t.Fatalf("nftRuleJSON(%q) = (%v, %v); want nil and wrapped %q", tc.rule, got, err, tc.message)
			}
			if tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Errorf("error %v does not wrap %v", err, tc.cause)
			}
		})
	}
}
