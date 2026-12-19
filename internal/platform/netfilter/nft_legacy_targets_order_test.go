package netfilter

import (
	"slices"
	"testing"
)

func TestNFTLegacyTargetsKeepsAllMapEdges(t *testing.T) {
	entries := []any{
		[]any{float64(80), nftExpr{"jump": nftExpr{"target": "branch-z"}}},
		[]any{float64(443), nftExpr{"accept": nil}},
		[]any{float64(8443), nftExpr{"goto": nftExpr{"target": "branch-a"}}},
	}
	for _, tt := range []struct {
		name string
		data any
		maps map[string][]any
	}{
		{"inline", nftExpr{"set": entries}, nil},
		{"named", "@ports", map[string][]any{"ports": entries}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			expr := nftExpr{"vmap": nftExpr{
				"key":  nftExpr{"payload": nftExpr{"protocol": "tcp", "field": "dport"}},
				"data": tt.data,
			}}
			got, err := nftLegacyTargets(expr, tt.maps)
			if want := []string{"branch-z", "branch-a"}; err != nil || !slices.Equal(got, want) {
				t.Fatalf("legacy targets = %v (%v), want %v", got, err, want)
			}
		})
	}
}
