package netfilter

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
			require.NoError(t, json.Unmarshal([]byte(tc.want), &want))
			got, err := nftRuleJSON(tc.rule)
			require.NoError(t, err, "nftRuleJSON(%q)", tc.rule)
			require.Equal(t, want, got, "nftRuleJSON(%q)", tc.rule)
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
			require.Nil(t, got, "nftRuleJSON(%q)", tc.rule)
			require.EqualError(t, err, tc.message, "nftRuleJSON(%q)", tc.rule)
			require.NotNil(t, errors.Unwrap(err), "nftRuleJSON(%q) error must wrap a cause", tc.rule)
			if tc.cause != nil {
				assert.ErrorIs(t, err, tc.cause)
			}
		})
	}
}

func TestNFTRuleJSONActionsRegression(t *testing.T) {
	for _, tc := range []struct {
		name, rule, want string
	}{
		{
			"range preserves endpoint and predicate order",
			"tcp dport 443 redirect to :19001-19000",
			`[
				{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},
				{"redirect":{"port":{"range":[19001,19000]}}}
			]`,
		},
		{
			"range preserves decimal fallback for either endpoint",
			"redirect to :invalid-65536",
			`[{"redirect":{"port":{"range":[0,65535]}}}]`,
		},
		{
			"colon alone preserves scalar fallback",
			"redirect to :",
			`[{"redirect":{"port":0}}]`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want []nftExpr
			require.NoError(t, json.Unmarshal([]byte(tc.want), &want))
			got, err := nftRuleJSON(tc.rule)
			assert.NoError(t, err, "nftRuleJSON(%q)", tc.rule)
			assert.Equal(t, want, got, "nftRuleJSON(%q)", tc.rule)
		})
	}

	for _, tc := range []struct {
		name, rule, clause string
	}{
		{"redirect missing target", "redirect to", "redirect"},
		{"redirect wrong connector", "redirect via :1053", "redirect"},
		{"TPROXY missing verdict", "tproxy to 192.0.2.3:7902 meta mark set meta mark | 0x2400", "tproxy"},
		{"TPROXY wrong connector", "tproxy via 192.0.2.3:7902 meta mark set meta mark | 0x2400 accept", "tproxy"},
		{"TPROXY wrong verdict", "udp dport 443 tproxy to 192.0.2.3:7902 meta mark set meta mark | 0x2400 return", "tproxy"},
		{"reject wrong reason", "reject with icmp type host-unreachable", "reject"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := nftRuleJSON(tc.rule)
			want := "unrecognized nft JSON: unsupported rendered rule clause \"" + tc.clause + "\""
			assert.Nil(t, got, "nftRuleJSON(%q)", tc.rule)
			assert.ErrorIs(t, err, errNFTUnsupportedOutput, "nftRuleJSON(%q)", tc.rule)
			assert.EqualError(t, err, want, "nftRuleJSON(%q)", tc.rule)
		})
	}
}

func TestNFTPredicateJSONRegression(t *testing.T) {
	const invalidInterface = "invalid rendered nft interface: invalid syntax"
	for _, tc := range []struct {
		name, clause string
		count        int
		want, err    string
	}{
		{"empty", "", 0, `null`, ""},
		{"terminal", "return", 0, `null`, ""},
		{"short interface", "iifname", 0, `null`, ""},
		{"empty quoted interface", `iifname ""`, 2, `{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":""}}`, ""},
		{"escaped interface", `iifname "lan\x2dguest" return`, 2, `{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lan-guest"}}`, ""},
		{"invalid interface", `iifname lan return`, 0, `null`, invalidInterface},
		{"short protocol", "meta l4proto", 0, `null`, ""},
		{"short port", "udp dport", 0, `null`, ""},
		{"short IP source", "ip saddr", 0, `null`, ""},
		{"short conntrack direction", "ct direction", 0, `null`, ""},
		{"short conntrack status", "ct status", 0, `null`, ""},
		{"conntrack tuple", "ct original proto-dst 53 return", 4, `{"match":{"op":"==","left":{"ct":{"key":"proto-dst","dir":"original"}},"right":53}}`, ""},
		{"short conntrack tuple", "ct original proto-dst", 0, `null`, ""},
		{"wrong conntrack field", "ct original proto-src 53", 0, `null`, ""},
		{"FIB type", "fib daddr type local", 4, `{"match":{"op":"==","left":{"fib":{"result":"type","flags":["daddr"]}},"right":"local"}}`, ""},
		{"short FIB type", "fib daddr type", 0, `null`, ""},
		{"wrong FIB field", "fib daddr scope local", 0, `null`, ""},
		{"wrong FIB address", "fib saddr type local", 0, `null`, ""},
		{"protocol", "meta l4proto udp return", 3, `{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"udp"}}`, ""},
		{"DNS protocol set", "meta l4proto { tcp, udp }", 6, `{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":["tcp","udp"]}}}`, ""},
		{"reversed DNS protocols", "meta l4proto { udp, tcp }", 3, `{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"{"}}`, ""},
		{"missing DNS set close", "meta l4proto { tcp, udp", 3, `{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"{"}}`, ""},
		{"IP host source", "ip saddr 192.0.2.3/32 return", 3, `{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"192.0.2.3"}}`, ""},
		{"IP destination prefix", "ip daddr 198.51.100.17/24", 3, `{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":{"prefix":{"addr":"198.51.100.17","len":24}}}}`, ""},
		{"literal IP source", "ip saddr 192.0.2.9", 3, `{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"192.0.2.9"}}`, ""},
		{"unsupported IP field", "ip protocol 6", 0, `null`, ""},
		{"TCP port", "tcp dport 853", 3, `{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":853}}`, ""},
		{"UDP port set", "udp dport { 443, 53 } return", 6, `{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":{"set":[443,53]}}}`, ""},
		{"TH port set without comma", "th dport { 53 443 }", 6, `{"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":{"set":[53,443]}}}`, ""},
		{"missing port set open", "udp dport 53 67 68 }", 3, `{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":53}}`, ""},
		{"missing port set close", "udp dport { 53, 443 return", 3, `{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":0}}`, ""},
		{"short port set", "udp dport { 53, 443", 3, `{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":0}}`, ""},
		{"port overflow", "udp dport 65536", 3, `{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":65535}}`, ""},
		{"conntrack direction", "ct direction reply return", 3, `{"match":{"op":"==","left":{"ct":{"key":"direction"}},"right":"reply"}}`, ""},
		{"conntrack status", "ct status dnat return", 3, `{"match":{"op":"in","left":{"ct":{"key":"status"}},"right":"dnat"}}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want nftExpr
			require.NoError(t, json.Unmarshal([]byte(tc.want), &want))
			got, count, err := nftPredicateJSON(strings.Fields(tc.clause))
			assert.Equal(t, tc.count, count, "predicate %q", tc.clause)
			assert.Equal(t, want, got, "predicate %q", tc.clause)
			if tc.err == "" {
				assert.NoError(t, err, "predicate %q", tc.clause)
			} else {
				assert.EqualError(t, err, tc.err, "predicate %q", tc.clause)
				assert.ErrorIs(t, err, strconv.ErrSyntax, "predicate %q", tc.clause)
			}
		})
	}
}
