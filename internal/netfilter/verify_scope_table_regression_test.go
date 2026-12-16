package netfilter

import (
	"strings"
	"testing"
)

func TestVerifyScopeTableDiagnostics(t *testing.T) {
	want := []scopeChain{
		{name: "alpha", kind: "filter", hook: "prerouting", priority: -300, rules: []string{"drop", "accept"}},
		{name: "beta", kind: "nat", hook: "output", priority: -105, rules: []string{"accept"}},
	}

	const (
		table = `{"table":{"family":"ip","name":"keenproxy_scope"}}`
		alpha = `{"chain":{"family":"ip","table":"keenproxy_scope","name":"alpha","type":"filter","hook":"prerouting","prio":-300,"policy":"accept"}}`
		beta  = `{"chain":{"family":"ip","table":"keenproxy_scope","name":"beta","type":"nat","hook":"output","prio":-105,"policy":"accept"}}`
		drop  = `"keenproxy:d90ee9ccf6bea1d2942a7b21319338198dec2a746f8a0d0771621f00da2e0864"`
		allow = `"keenproxy:c125d0397b605657bc89340953f5f2897a7e00a9b7d3474fa53720c8ccbbb3e3"`

		alphaDrop  = `{"rule":{"family":"ip","table":"keenproxy_scope","chain":"alpha","expr":[{"drop":null}],"comment":` + drop + `}}`
		alphaAllow = `{"rule":{"family":"ip","table":"keenproxy_scope","chain":"alpha","expr":[{"accept":null}],"comment":` + allow + `}}`
		betaAllow  = `{"rule":{"family":"ip","table":"keenproxy_scope","chain":"beta","expr":[{"accept":null}],"comment":` + allow + `}}`

		incomplete = "nft table ip keenproxy_scope is missing or incomplete"
		alphaHook  = "nft chain alpha is missing or has the wrong hook"
		betaHook   = "nft chain beta is missing or has the wrong hook"
		alphaRules = "nft chain alpha is missing required rules"
		betaRules  = "nft chain beta is missing required rules"
		alphaFirst = "nft chain alpha has a stale or unexpected rule at position 1"
		alphaNext  = "nft chain alpha has a stale or unexpected rule at position 2"
	)
	dump := func(objects ...string) string { return `{"nftables":[` + strings.Join(objects, ",") + `]}` }
	merge := func(first, second string) string {
		return strings.TrimSuffix(first, "}") + "," + strings.TrimPrefix(second, "{")
	}
	// Dump order differs from plan order, and rule order only matters within a chain.
	good := dump(table, beta, alpha, alphaDrop, betaAllow, alphaAllow)
	change := func(old, next string) string { return strings.Replace(good, old, next, 1) }
	badAlpha := strings.Replace(alpha, `"policy":"accept"`, `"policy":"drop"`, 1)
	badBeta := strings.Replace(beta, `"hook":"output"`, `"hook":"input"`, 1)
	staleDrop := strings.Replace(alphaDrop, drop, `"old-drop"`, 1)
	staleAllow := strings.Replace(alphaAllow, allow, `"old-accept"`, 1)

	for _, tc := range []struct {
		name, raw, message string
	}{
		{"valid interleaved rules", good, ""},
		{"syntax", `{"nftables":[`, "decode nft table: unexpected end of JSON input"},
		{"wrong priority JSON type", change(`"prio":-300`, `"prio":"-300"`),
			"decode nft table: json: cannot unmarshal string into Go struct field .nftables.2.chain.prio of type int"},
		{"missing table before wrong hook", dump(beta, badAlpha, alphaDrop, betaAllow, alphaAllow), incomplete},
		{"wrong table name", change(table, `{"table":{"family":"ip","name":"other","table":"keenproxy_scope"}}`), incomplete},
		{"wrong table family", change(table, strings.Replace(table, `"ip"`, `"inet"`, 1)), incomplete},
		{"chain missing before examining hooks", dump(table, badAlpha, alphaDrop, betaAllow, alphaAllow), incomplete},
		{"chain from foreign family", change(alpha, strings.Replace(alpha, `"ip"`, `"ip6"`, 1)), incomplete},
		{"chain from foreign table", change(alpha, strings.Replace(alpha, `"keenproxy_scope"`, `"other"`, 1)), incomplete},
		{"extra chain", change(beta, beta+`,`+strings.Replace(beta, `"beta"`, `"extra"`, 1)), incomplete},
		{"same chain count but wrong name", change(alpha, strings.Replace(alpha, `"alpha"`, `"extra"`, 1)), alphaHook},
		{"wrong chain type", change(`"type":"filter"`, `"type":"nat"`), alphaHook},
		{"wrong chain hook", change(`"hook":"prerouting"`, `"hook":"input"`), alphaHook},
		{"wrong chain priority", change(`"prio":-300`, `"prio":-299`), alphaHook},
		{"wrong chain policy", change(alpha, badAlpha), alphaHook},
		{"last matching chain wins", change(alpha, badAlpha+`,`+alpha), ""},
		{"last matching chain can invalidate", change(alpha, alpha+`,`+badAlpha), alphaHook},
		{"missing rule bucket before wrong hook", dump(table, beta, badAlpha, alphaDrop, alphaAllow), incomplete},
		{"rule from foreign family", change(betaAllow, strings.Replace(betaAllow, `"ip"`, `"ip6"`, 1)), incomplete},
		{"rule from foreign table", change(betaAllow, strings.Replace(betaAllow, `"keenproxy_scope"`, `"other"`, 1)), incomplete},
		{"missing rule expression", change(`,"expr":[{"accept":null}]`, ""), incomplete},
		{"empty rule expression", change(`"expr":[{"accept":null}]`, `"expr":[]`), incomplete},
		{"extra rule bucket", change(betaAllow, betaAllow+`,`+strings.Replace(betaAllow, `"beta"`, `"extra"`, 1)), incomplete},
		{"same rule bucket count but wrong name", change(betaAllow, strings.Replace(betaAllow, `"beta"`, `"extra"`, 1)), betaRules},
		{"too few rules", dump(table, beta, alpha, alphaDrop, betaAllow), alphaRules},
		{"too many rules", change(alphaAllow, alphaAllow+`,`+alphaAllow), alphaRules},
		{"hook before rule count in the same chain", dump(table, beta, badAlpha, alphaDrop, betaAllow), alphaHook},
		{"rule count before checking comments", dump(table, beta, alpha, staleDrop, betaAllow), alphaRules},
		{"stale first rule", change(alphaDrop, staleDrop), alphaFirst},
		{"stale second rule", change(alphaAllow, staleAllow), alphaNext},
		{"swapped rules", dump(table, beta, alpha, alphaAllow, betaAllow, alphaDrop), alphaFirst},
		{"first stale rule wins", dump(table, beta, alpha, staleDrop, betaAllow, staleAllow), alphaFirst},
		{"prior chain rule drift before later hook error", dump(table, badBeta, alpha, alphaDrop, betaAllow, staleAllow), alphaNext},
		{"later hook error when prior chain is valid", change(beta, badBeta), betaHook},
		{"ignore unrelated objects",
			dump(`{"metainfo":{"json_schema_version":1}}`, table, table, beta, alpha, alphaDrop, betaAllow, alphaAllow,
				`{"set":{"family":"ip","table":"keenproxy_scope","name":"ignored"}}`,
				strings.Replace(badAlpha, `"ip"`, `"inet"`, 1), strings.Replace(badAlpha, `"keenproxy_scope"`, `"other"`, 1),
				strings.Replace(staleDrop, `"ip"`, `"inet"`, 1), strings.Replace(staleDrop, `"keenproxy_scope"`, `"other"`, 1),
				strings.Replace(staleDrop, `"expr":[{"drop":null}]`, `"expr":null`, 1)), ""},
		{"match table before chain, and chain before rule",
			dump(beta, merge(alpha, staleDrop), alphaDrop, betaAllow, alphaAllow, merge(table, badAlpha)), ""},
		{"nonmatching table does not hide matching chain",
			change(alpha, merge(`{"table":{"family":"inet","name":"keenproxy_scope"}}`, alpha)), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := verifyScopeTable([]byte(tc.raw), want)
			if tc.message == "" {
				if got != nil {
					t.Fatalf("verifyScopeTable returned %v, want success", got)
				}
			} else if got == nil || got.Error() != tc.message {
				t.Fatalf("verifyScopeTable returned %v, want %q", got, tc.message)
			}
		})
	}
}
