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

func TestCheckNFTLegacyJumpsSnapshot(t *testing.T) {
	const (
		table = `{"table":{"family":"ip","name":"nat","handle":3}}`
		root  = `{"chain":{"family":"ip","table":"nat","name":"base","hook":"prerouting"}}`
		other = `{"chain":{"family":"ip","table":"nat","name":"other"}}`
		last  = `{"chain":{"family":"ip","table":"nat","name":"last","hook":"output"}}`
		jump  = `{"jump":{"target":"KEENPROXY_TCP"}}`
		toUDP = `{"goto":{"target":"KEENPROXY_UDP"}}`
	)
	rule := func(chain, exprs string) string {
		return `{"rule":{"family":"ip","table":"nat","chain":"` + chain + `","expr":[` + exprs + `]}}`
	}
	mapping := func(kind, elems string) string {
		return `{"map":{"family":"ip","table":"nat","name":"ports","map":"` + kind + `","elem":[` + elems + `]}}`
	}
	vmap := func(data string) string { return `{"vmap":{"data":` + data + `}}` }
	reachable := func(chain string) string {
		return "legacy interception chain " + chain + " is reachable from a base hook"
	}
	for _, tc := range []struct {
		name        string
		objects     []string
		unsupported string
		intercept   string
		zeroHandle  bool
	}{
		{name: "unknown object, detached malformed expression, hooked cycle and forward declarations", objects: []string{
			rule("other", `{"goto":{"target":"base"}}`),
			rule("base", `{"accept":null},{"jump":{"target":"other"}}`),
			rule("detached", `{}`),
			`{"chain":{"family":"ip","table":"nat","name":"detached"}}`,
			`{"set":{"family":"ip","table":"nat","name":"unrelated"}}`,
			other, root, table,
		}},
		{name: "missing table precedes orphan rule", objects: []string{rule("absent", jump)}, unsupported: "legacy table missing from its dump"},
		{name: "duplicate table", objects: []string{table, table}, unsupported: "invalid legacy table identity"},
		{name: "changed table handle", objects: []string{strings.Replace(table, `"handle":3`, `"handle":17`, 1)}, unsupported: "invalid legacy table identity"},
		{name: "matching zero handle", objects: []string{strings.Replace(table, `"handle":3`, `"handle":0`, 1)}, unsupported: "invalid legacy table identity", zeroHandle: true},
		{name: "wrong table name", objects: []string{strings.Replace(table, `"nat"`, `"mangle"`, 1)}, unsupported: "invalid legacy table identity"},
		{name: "wrong table family", objects: []string{strings.Replace(table, `"ip"`, `"ip6"`, 1)}, unsupported: "invalid legacy table identity"},
		{name: "malformed table", objects: []string{strings.Replace(table, `"handle":3`, `"handle":"3"`, 1)}, unsupported: "invalid legacy table identity"},
		{name: "duplicate chain precedes traversal", objects: []string{table, root, rule("base", jump), root}, unsupported: "invalid legacy chain"},
		{name: "wrong chain table", objects: []string{table, strings.Replace(root, `"nat"`, `"mangle"`, 1)}, unsupported: "invalid legacy chain"},
		{name: "empty chain name", objects: []string{table, strings.Replace(root, `"base"`, `""`, 1)}, unsupported: "invalid legacy chain"},
		{name: "malformed chain", objects: []string{table, strings.Replace(root, `"prerouting"`, `42`, 1)}, unsupported: "invalid legacy chain"},
		{name: "empty expression list in detached rule", objects: []string{table, other, rule("other", "")}, unsupported: "invalid legacy rule"},
		{name: "missing rule source chain", objects: []string{table, rule("", jump)}, unsupported: "invalid legacy rule"},
		{name: "wrong rule family", objects: []string{table, root, strings.Replace(rule("base", jump), `"ip"`, `"ip6"`, 1)}, unsupported: "invalid legacy rule"},
		{name: "malformed rule", objects: []string{table, root, rule("base", `3`)}, unsupported: "invalid legacy rule"},
		{name: "first malformed object wins", objects: []string{table, root, rule("base", ""), root}, unsupported: "invalid legacy rule"},
		{name: "orphan rule precedes reachable legacy target", objects: []string{table, root, rule("base", jump), rule("absent", toUDP)}, unsupported: "legacy rule has no chain"},
		{name: "legacy prefix wins over missing target chain", objects: []string{table, root, rule("base", jump)}, intercept: "KEENPROXY_TCP"},
		{name: "missing ordinary target precedes later expression", objects: []string{table, root, rule("base", `{"jump":{"target":"absent"}},`+jump)}, unsupported: "legacy verdict target has no chain"},
		{name: "last base hook first", objects: []string{table, root, last, rule("base", jump), rule("last", toUDP)}, intercept: "KEENPROXY_UDP"},
		{name: "last ordinary edge explored first", objects: []string{
			table, root, other, strings.Replace(last, `,"hook":"output"`, "", 1),
			rule("base", `{"jump":{"target":"other"}}`), rule("base", `{"goto":{"target":"last"}}`),
			rule("other", jump), rule("last", toUDP),
		}, intercept: "KEENPROXY_UDP"},
		{name: "first matching expression in first rule", objects: []string{table, root, rule("base", jump+`,{}`), rule("base", toUDP)}, intercept: "KEENPROXY_TCP"},
		{name: "invalid first expression takes precedence", objects: []string{table, root, rule("base", `{"jump":{"target":"base"},"accept":null},`+jump)}, unsupported: "invalid legacy expression"},
		{name: "empty reachable expression", objects: []string{table, root, rule("base", `{}`)}, unsupported: "invalid legacy expression"},
		{name: "empty goto target", objects: []string{table, root, rule("base", `{"goto":{"target":""}}`)}, unsupported: "invalid legacy goto target"},
		{name: "invalid map declaration even when unused", objects: []string{table, strings.Replace(mapping("mark", ""), `"ports"`, `""`, 1)}, unsupported: "invalid legacy map"},
		{name: "map from wrong table", objects: []string{table, strings.Replace(mapping("verdict", ""), `"nat"`, `"mangle"`, 1)}, unsupported: "invalid legacy map"},
		{name: "malformed map declaration", objects: []string{table, strings.Replace(mapping("verdict", ""), `"elem":[]`, `"elem":42`, 1)}, unsupported: "invalid legacy map"},
		{name: "detached malformed map references and values ignored", objects: []string{table, other, rule("other", vmap(`"@missing"`)), mapping("verdict", `42`)}},
		{name: "non-verdict named reference", objects: []string{table, root, rule("base", vmap(`"@ports"`)), mapping("mark", "")}, unsupported: "invalid legacy verdict map reference"},
		{name: "unprefixed named reference", objects: []string{table, root, rule("base", vmap(`"ports"`)), mapping("verdict", "")}, unsupported: "invalid legacy verdict map reference"},
		{name: "empty named verdict map is resolvable", objects: []string{table, root, rule("base", vmap(`"@ports"`)), strings.Replace(mapping("verdict", ""), `,"elem":[]`, "", 1)}},
		{name: "last verdict declaration wins, non-verdict does not replace it", objects: []string{
			table, root, rule("base", vmap(`"@ports"`)), mapping("verdict", `[1,`+toUDP+`]`),
			mapping("verdict", `[2,`+jump+`]`), mapping("mark", ""),
		}, intercept: "KEENPROXY_TCP"},
		{name: "incomplete inline set", objects: []string{table, root, rule("base", vmap(`{"set":null}`))}, unsupported: "invalid legacy verdict map reference"},
		{name: "inline map verdict order", objects: []string{table, root, rule("base", vmap(`{"set":[[1,{"accept":null}],[2,`+toUDP+`],[3,`+jump+`]]}`))}, intercept: "KEENPROXY_UDP"},
		{name: "invalid later map element takes precedence over first target", objects: []string{table, root, rule("base", vmap(`{"set":[[1,`+jump+`],[2]]}`))}, unsupported: "invalid legacy verdict map element"},
		{name: "invalid map verdict shape", objects: []string{table, root, rule("base", vmap(`{"set":[[1,"accept"]]}`))}, unsupported: "invalid legacy expression"},
		{name: "nested map precedes verdict decoding", objects: []string{table, root, rule("base", vmap(`{"set":[[1,{"accept":null,"vmap":null}]]}`))}, unsupported: "invalid nested legacy verdict map"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inventory := nftTestLegacyInventory
			if tc.zeroHandle {
				inventory = strings.Replace(inventory, `"handle":3`, `"handle":0`, 1)
			}
			r := &nftTestRunner{out: map[string]string{
				nftTestInventory: inventory,
				nftTestLegacyNAT: `{"nftables":[` + strings.Join(tc.objects, ",") + `]}`,
			}}
			err := (&Firewall{Run: r}).CheckNFTLegacyJumps(t.Context())
			switch {
			case tc.unsupported != "":
				require.ErrorIs(t, err, errNFTUnsupportedOutput)
				require.EqualError(t, err, "inspect legacy interception in nft table ip nat: unrecognized nft JSON: "+tc.unsupported)
			case tc.intercept != "":
				require.NotErrorIs(t, err, errNFTUnsupportedOutput)
				require.EqualError(t, err, "inspect legacy interception in nft table ip nat: "+reachable(tc.intercept))
			default:
				require.NoError(t, err)
			}
		})
	}
}

// legacyCancelRunner makes a query observe cancellation without using a host command.
type legacyCancelRunner struct {
	nftTestRunner
	before func(context.Context, string)
}

func (r *legacyCancelRunner) Capture(ctx context.Context, name string, args ...string) ([]byte, error) {
	r.before(ctx, name+" "+strings.Join(args, " "))
	output, err := r.nftTestRunner.Capture(ctx, name, args...)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return output, err
}

func TestCheckNFTLegacyJumpsQueryOrderAndErrors(t *testing.T) {
	const (
		mangle = "nft -j -a -s list table ip mangle"
		filter = "nft -j -a -s list table ip filter"
	)
	queryErr := errors.New("table query failed")
	for _, tc := range []struct {
		name, stopAt, prefix string
		err                  error
		calls                []nftTestCall
	}{
		{name: "all present tables in fixed order", calls: []nftTestCall{{args: nftTestInventory}, {args: nftTestLegacyNAT}, {args: mangle}, {args: filter}}},
		{name: "inventory error", stopAt: nftTestInventory, prefix: "list nft tables: ", err: queryErr, calls: []nftTestCall{{args: nftTestInventory}}},
		{name: "inventory cancellation", stopAt: nftTestInventory, prefix: "list nft tables: ", err: context.Canceled, calls: []nftTestCall{{args: nftTestInventory}}},
		{name: "detail error stops without looking at filter", stopAt: mangle, prefix: "inspect legacy interception in nft table ip mangle: ", err: queryErr, calls: []nftTestCall{{args: nftTestInventory}, {args: nftTestLegacyNAT}, {args: mangle}}},
		{name: "detail cancellation stops without looking at filter", stopAt: mangle, prefix: "inspect legacy interception in nft table ip mangle: ", err: context.Canceled, calls: []nftTestCall{{args: nftTestInventory}, {args: nftTestLegacyNAT}, {args: mangle}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			const (
				natTable    = `{"table":{"family":"ip","name":"nat","handle":3}}`
				mangleTable = `{"table":{"family":"ip","name":"mangle","handle":4}}`
				filterTable = `{"table":{"family":"ip","name":"filter","handle":5}}`
			)
			r := &legacyCancelRunner{
				nftTestRunner: nftTestRunner{out: map[string]string{
					nftTestInventory: `{"nftables":[` + filterTable + `,` + mangleTable + `,` + natTable + `]}`,
					nftTestLegacyNAT: `{"nftables":[` + natTable + `]}`,
					mangle:           `{"nftables":[` + mangleTable + `]}`,
					filter:           `{"nftables":[` + filterTable + `]}`,
				}, errs: map[string]error{tc.stopAt: tc.err}},
				before: func(_ context.Context, key string) {
					if key == tc.stopAt && errors.Is(tc.err, context.Canceled) {
						cancel()
					}
				},
			}
			if errors.Is(tc.err, context.Canceled) {
				delete(r.errs, tc.stopAt) // The canceled command must return ctx.Err itself.
			}
			err := (&Firewall{Run: r}).CheckNFTLegacyJumps(ctx)
			if tc.err == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.err)
				require.EqualError(t, err, tc.prefix+tc.err.Error())
			}
			require.Equal(t, tc.calls, r.calls)
		})
	}
}
