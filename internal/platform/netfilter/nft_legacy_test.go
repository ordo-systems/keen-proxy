package netfilter

import (
	"context"
	"errors"
	"strings"
	"testing"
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
				if !errors.Is(err, tc.err) {
					t.Fatalf("check = %v; want query error %v", err, tc.err)
				}
			case tc.want != "":
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("check = %v; want diagnostic containing %q", err, tc.want)
				}
			default:
				if err != nil {
					t.Fatal(err)
				}
			}
			wantCalls := 2
			if tc.inventory == nftTestFW4Inventory {
				wantCalls = 1
			}
			if len(r.calls) != wantCalls || r.calls[0].args != nftTestInventory ||
				wantCalls == 2 && r.calls[1] != (nftTestCall{args: nftTestLegacyNAT}) {
				t.Fatalf("unexpected legacy queries: %v", r.calls)
			}
		})
	}
}

func TestNFTScopeConflictBlocksInstallAndStatusNotRemoval(t *testing.T) {
	inventory := strings.Replace(nftTestOwnedInventory, `]}`, `,{"table":{"family":"ip","name":"keenproxy_scope","handle":44}}]}`, 1)
	r := &nftTestRunner{out: map[string]string{nftTestInventory: inventory}}
	f := &Firewall{Run: r}
	ctx, p := context.Background(), nftRuntimeTestPlan()
	if err := f.PreflightNFT(ctx, p); err == nil || !strings.Contains(err.Error(), "keenproxy_scope") {
		t.Fatalf("preflight scope collision = %v", err)
	}
	if err := f.Apply(ctx, p); err == nil || !strings.Contains(err.Error(), "keenproxy_scope") {
		t.Fatalf("apply scope collision = %v", err)
	}
	if _, hooks, err := f.NFTStatus(ctx, p); err == nil || hooks["dns"] {
		t.Fatalf("status allowed colliding tables: %v, %v", hooks, err)
	}
	if len(r.calls) != 3 {
		t.Fatalf("scope check must use the existing inventory without mutation: %v", r.calls)
	}
	if err := f.RemoveNFT(ctx); err != nil {
		t.Fatalf("cannot remove own table with scope present: %v", err)
	}
	if len(r.calls) != 5 || r.calls[4] != (nftTestCall{args: "nft -f -", input: "delete table ip handle 42\n"}) {
		t.Fatalf("removal interfered with the separate scope table: %v", r.calls)
	}
}
