package netfilter

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	nftTestLegacyInventory = `{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}},{"table":{"family":"inet","name":"filter","handle":2}},{"table":{"family":"ip","name":"nat","handle":3}}]}`
	nftTestLegacyNAT       = "nft -j -a -s list table ip nat"
	nftTestLegacyHeads     = `{"nftables":[
		{"table":{"family":"ip","name":"nat","handle":3}},
		{"chain":{"family":"ip","table":"nat","name":"PREROUTING","hook":"prerouting","type":"nat","prio":-100,"policy":"accept"}},
		{"chain":{"family":"ip","table":"nat","name":"other"}},
		{"chain":{"family":"ip","table":"nat","name":"KEENPROXY_TCP"}}`
	nftTestLegacyNested = `,{"rule":{"family":"ip","table":"nat","chain":"other","expr":[{"goto":{"target":"KEENPROXY_TCP"}}]}}`
)

func TestCheckNFTLegacyJumps(t *testing.T) {
	listError := errors.New("nft table disappeared while inspecting it")
	for _, tc := range []struct {
		name, inventory, objects string
		err                      error
		want                     string
	}{
		{name: "tables absent", inventory: nftTestFW4Inventory},
		{name: "detached empty chain", inventory: nftTestLegacyInventory},
		{name: "unreachable goto", inventory: nftTestLegacyInventory, objects: nftTestLegacyNested},
		{name: "direct jump", inventory: nftTestLegacyInventory, objects: `,{"rule":{"family":"ip","table":"nat","chain":"PREROUTING","expr":[{"jump":{"target":"KEENPROXY_TCP"}}]}}`, want: "KEENPROXY_TCP"},
		{name: "indirect goto", inventory: nftTestLegacyInventory, objects: nftTestLegacyNested + `,{"rule":{"family":"ip","table":"nat","chain":"PREROUTING","expr":[{"jump":{"target":"other"}}]}}`, want: "KEENPROXY_TCP"},
		{name: "verdict map jump", inventory: nftTestLegacyInventory, objects: `,{"map":{"family":"ip","table":"nat","name":"ports","map":"verdict","elem":[[443,{"jump":{"target":"KEENPROXY_TCP"}}]]}},{"rule":{"family":"ip","table":"nat","chain":"PREROUTING","expr":[{"vmap":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@ports"}}]}}`, want: "KEENPROXY_TCP"},
		{name: "table query failed", inventory: nftTestLegacyInventory, err: listError},
		{name: "malformed reachable verdict", inventory: nftTestLegacyInventory, objects: `,{"rule":{"family":"ip","table":"nat","chain":"PREROUTING","expr":[{"jump":{"target":9}}]}}`, want: "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &nftTestRunner{
				out:  map[string]string{nftTestInventory: tc.inventory, nftTestLegacyNAT: nftTestLegacyHeads + tc.objects + `]}`},
				errs: map[string]error{nftTestLegacyNAT: tc.err},
			}
			f := &Firewall{Run: r}
			err := f.CheckNFTLegacyJumps(context.Background())
			switch {
			case tc.err != nil:
				require.ErrorIs(t, err, tc.err)
			case tc.want != "":
				require.ErrorContains(t, err, tc.want)
			default:
				require.NoError(t, err)
			}
			wantCalls := []nftTestCall{{args: nftTestInventory}, {args: nftTestLegacyNAT}}
			if tc.inventory == nftTestFW4Inventory {
				wantCalls = []nftTestCall{{args: nftTestInventory}}
			}
			require.Equal(t, wantCalls, r.calls, "unexpected legacy queries")
		})
	}
}

func TestNFTScopeConflictBlocksInstallAndStatusNotRemoval(t *testing.T) {
	inventory := strings.Replace(nftTestOwnedInventory, `]}`, `,{"table":{"family":"ip","name":"keenproxy_scope","handle":44}}]}`, 1)
	r := &nftTestRunner{out: map[string]string{nftTestInventory: inventory}}
	f := &Firewall{Run: r}
	ctx, p := context.Background(), nftRuntimeTestPlan()
	require.ErrorContains(t, f.PreflightNFT(ctx, p), "keenproxy_scope", "preflight scope collision")
	require.ErrorContains(t, f.Apply(ctx, p), "keenproxy_scope", "apply scope collision")
	_, hooks, err := f.NFTStatus(ctx, p)
	require.Error(t, err, "status allowed colliding tables: %v", hooks)
	require.False(t, hooks["dns"], "status allowed colliding tables: %v", hooks)
	require.Len(t, r.calls, 3, "scope check must use the existing inventory without mutation: %v", r.calls)
	require.NoError(t, f.RemoveNFT(ctx), "cannot remove own table with scope present")
	require.Len(t, r.calls, 5, "removal interfered with the separate scope table: %v", r.calls)
	require.Equal(t, nftTestCall{args: "nft -f -", input: "delete table ip handle 42\n"}, r.calls[4], "removal interfered with the separate scope table: %v", r.calls)
}
