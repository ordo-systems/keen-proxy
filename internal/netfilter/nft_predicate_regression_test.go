package netfilter

import (
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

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
			if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
				t.Fatal(err)
			}
			got, count, err := nftPredicateJSON(strings.Fields(tc.clause))
			if count != tc.count || !reflect.DeepEqual(got, want) {
				t.Errorf("predicate %q = (%#v, %d); want (%#v, %d)", tc.clause, got, count, want, tc.count)
			}
			if tc.err == "" {
				if err != nil {
					t.Errorf("predicate %q returned unexpected error: %v", tc.clause, err)
				}
			} else if err == nil || err.Error() != tc.err || !errors.Is(err, strconv.ErrSyntax) {
				t.Errorf("predicate %q error = %v; want %q wrapping strconv.ErrSyntax", tc.clause, err, tc.err)
			}
		})
	}
}
