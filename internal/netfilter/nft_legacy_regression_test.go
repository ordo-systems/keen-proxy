package netfilter

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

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
			want := ""
			switch {
			case tc.unsupported != "":
				want = "inspect legacy interception in nft table ip nat: unrecognized nft JSON: " + tc.unsupported
			case tc.intercept != "":
				want = "inspect legacy interception in nft table ip nat: " + reachable(tc.intercept)
			}
			got := ""
			if err != nil {
				got = err.Error()
			}
			if got != want || errors.Is(err, errNFTUnsupportedOutput) != (tc.unsupported != "") {
				t.Fatalf("check = %v; want diagnostic %q (unsupported: %t)", err, want, tc.unsupported != "")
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
					if key == tc.stopAt && tc.err == context.Canceled {
						cancel()
					}
				},
			}
			if tc.err == context.Canceled {
				delete(r.errs, tc.stopAt) // The canceled command must return ctx.Err itself.
			}
			err := (&Firewall{Run: r}).CheckNFTLegacyJumps(ctx)
			if !errors.Is(err, tc.err) || tc.err != nil && err.Error() != tc.prefix+tc.err.Error() {
				t.Fatalf("check = %v; want cause %v with prefix %q", err, tc.err, tc.prefix)
			}
			if !slices.Equal(r.calls, tc.calls) {
				t.Fatalf("queries = %v; want %v", r.calls, tc.calls)
			}
		})
	}
}
