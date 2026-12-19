package netfilter

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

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
			if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
				t.Fatal(err)
			}
			got, err := nftRuleJSON(tc.rule)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("nftRuleJSON(%q) = (%v, %v); want (%v, nil)", tc.rule, got, err, want)
			}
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
			if got != nil || !errors.Is(err, errNFTUnsupportedOutput) || err.Error() != want {
				t.Errorf("nftRuleJSON(%q) = (%v, %v); want nil and wrapped %q", tc.rule, got, err, want)
			}
		})
	}
}
