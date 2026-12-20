package netfilter

import (
	"testing"

	"github.com/stretchr/testify/require"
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
			require.NoError(t, err)
			require.Equal(t, []string{"branch-z", "branch-a"}, got)
		})
	}
}
