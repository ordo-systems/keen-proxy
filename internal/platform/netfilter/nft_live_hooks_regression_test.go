package netfilter

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

const (
	hookSnapshotTable   = `{"table":{"family":"ip","name":"keenproxy","handle":42}}`
	hookSnapshotForeign = `{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"not-owned"}}`
	hookSnapshotChain   = `{"chain":{"family":"ip","table":"keenproxy","name":"dns","type":"nat","hook":"prerouting","prio":-99,"policy":"accept"}}`
	hookSnapshotRule    = `{"rule":{"family":"ip","table":"keenproxy","chain":"dns","expr":[{"counter":null},{"return":null}]}}`
	hookSnapshotOrphan  = `{"rule":{"family":"ip","table":"keenproxy","chain":"orphan","expr":[{"accept":null}]}}`
)

func hookSnapshot(t *testing.T, objects ...string) (nftLiveHooks, error) {
	t.Helper()
	var raw []map[string]json.RawMessage
	if err := json.Unmarshal([]byte("["+strings.Join(objects, ",")+"]"), &raw); err != nil {
		t.Fatal(err)
	}
	return readNFTLiveHooks(raw, 42)
}

func TestReadNFTLiveHooksOwnership(t *testing.T) {
	for _, tc := range []struct {
		name, table string
		wantErr     error
	}{
		{"foreign", hookSnapshotForeign, ErrNFTForeignTable},
		{"matching", `{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"keenproxy-managed-v1"}}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := hookSnapshot(t, tc.table)
			if err != tc.wantErr {
				t.Fatalf("read hooks = %v; want %v", err, tc.wantErr)
			}
		})
	}
}

func TestReadNFTLiveHooksObservations(t *testing.T) {
	priority := -99
	for _, tc := range []struct {
		name        string
		tableSuffix string
		extra       []string
		unexpected  bool
	}{
		{name: "empty flags", tableSuffix: `,"flags":[]`},
		{name: "comment and empty flags omitted by older nft"},
		{name: "null flags", tableSuffix: `,"flags":null`},
		{name: "dormant table", tableSuffix: `,"flags":["dormant"]`, unexpected: true},
		{name: "unrecognized flag", tableSuffix: `,"flags":["future"]`, unexpected: true},
		{name: "noncanonical empty flags", tableSuffix: `,"flags":[ ]`, unexpected: true},
		{name: "unexpected object before active table", extra: []string{`{"set":{"name":"extra"}}`}, unexpected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A rule can precede its chain and the table; its position relative
			// to other rules in the same chain still matters.
			objects := append([]string{hookSnapshotRule, `{"metainfo":{"json_schema_version":1}}`}, tc.extra...)
			table := strings.TrimSuffix(hookSnapshotTable, "}}") + tc.tableSuffix + "}}"
			got, err := hookSnapshot(t, append(objects, table,
				`{"chain":{"family":"ip","table":"keenproxy","name":"forward"}}`,
				`{"rule":{"family":"ip","table":"keenproxy","chain":"forward","expr":[{"drop":null}]}}`,
				hookSnapshotChain,
				`{"rule":{"family":"ip","table":"keenproxy","chain":"dns","expr":[{"redirect":{"port":1053}}]}}`,
			)...)
			want := nftLiveHooks{
				chains: map[string]nftLiveChain{
					"dns":     {Family: "ip", Table: "keenproxy", Name: "dns", Type: "nat", Hook: "prerouting", Prio: &priority, Policy: "accept"},
					"forward": {Family: "ip", Table: "keenproxy", Name: "forward"},
				},
				rules: map[string][][]nftExpr{
					"dns":     {{nftExpr{"counter": nil}, nftExpr{"return": nil}}, {nftExpr{"redirect": map[string]any{"port": float64(1053)}}}},
					"forward": {{nftExpr{"drop": nil}}},
				},
				unexpected: tc.unexpected,
			}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("read hooks = %+v, %v; want %+v, no error", got, err, want)
			}
		})
	}
}

func TestReadNFTLiveHooksDiagnostics(t *testing.T) {
	empty := nftLiveHooks{chains: map[string]nftLiveChain{}, rules: map[string][][]nftExpr{}}
	afterChain := nftLiveHooks{
		chains: map[string]nftLiveChain{"dns": {
			Family: "ip", Table: "keenproxy", Name: "dns", Type: "nat", Hook: "prerouting", Policy: "accept", Prio: new(-99),
		}},
		rules: map[string][][]nftExpr{},
	}
	partial := nftLiveHooks{chains: afterChain.chains, rules: map[string][][]nftExpr{
		"dns": {{nftExpr{"counter": nil}, nftExpr{"return": nil}}},
	}, unexpected: true}
	orphan := nftLiveHooks{chains: empty.chains, rules: map[string][][]nftExpr{
		"orphan": {{nftExpr{"accept": nil}}},
	}}
	const badTable = "managed table identity changed or is missing"
	const badChain = "invalid managed chain"
	const badRule = "invalid managed rule"
	const badExpr = "invalid managed rule expression"
	for _, tc := range []struct {
		name    string
		objects []string
		want    nftLiveHooks
		detail  string // an empty detail means the foreign-table sentinel
	}{
		{"missing table", nil, empty, "missing managed table"},
		{"wrong table family", []string{`{"table":{"family":"inet","name":"keenproxy","handle":42}}`}, empty, badTable},
		{"wrong table name", []string{`{"table":{"family":"ip","name":"other","handle":42}}`}, empty, badTable},
		{"changed handle before ownership", []string{`{"table":{"family":"ip","name":"keenproxy","handle":43,"comment":"not-owned"}}`}, empty, badTable},
		{"malformed table", []string{`{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":false}}`}, empty, badTable},
		{"duplicate table before ownership", []string{hookSnapshotTable, hookSnapshotChain, hookSnapshotForeign}, afterChain, badTable},
		{"malformed chain", []string{`{"chain":{"family":"ip","table":"keenproxy","name":"dns","prio":"bad"}}`}, empty, badChain},
		{"wrong chain family", []string{`{"chain":{"family":"ip6","table":"keenproxy","name":"dns"}}`}, empty, badChain},
		{"wrong chain table", []string{`{"chain":{"family":"ip","table":"other","name":"dns"}}`}, empty, badChain},
		{"unnamed chain", []string{`{"chain":{"family":"ip","table":"keenproxy"}}`}, empty, badChain},
		{"duplicate chain leaves first unchanged", []string{hookSnapshotChain, `{"chain":{"family":"ip","table":"keenproxy","name":"dns"}}`}, afterChain, badChain},
		{"malformed rule stops before foreign table", []string{`{"rule":{"family":"ip","table":"keenproxy","chain":"dns","expr":["bad"]}}`, hookSnapshotForeign}, empty, badRule},
		{"wrong rule family", []string{`{"rule":{"family":"ip6","table":"keenproxy","chain":"dns","expr":[{"return":null}]}}`}, empty, badRule},
		{"wrong rule table", []string{`{"rule":{"family":"ip","table":"other","chain":"dns","expr":[{"return":null}]}}`}, empty, badRule},
		{"unnamed rule chain", []string{`{"rule":{"family":"ip","table":"keenproxy","expr":[{"return":null}]}}`}, empty, badRule},
		{"empty rule", []string{`{"rule":{"family":"ip","table":"keenproxy","chain":"dns","expr":[]}}`}, empty, badRule},
		{"empty expression", []string{`{"rule":{"family":"ip","table":"keenproxy","chain":"dns","expr":[{}]}}`}, empty, badExpr},
		{"later malformed expression preserves previous observations", []string{
			`{"set":{}}`, hookSnapshotRule, hookSnapshotChain, hookSnapshotTable,
			`{"rule":{"family":"ip","table":"keenproxy","chain":"dns","expr":[{"counter":null},{"accept":null,"return":null}]}}`,
			hookSnapshotOrphan,
		}, partial, badExpr},
		{"foreign table preserves earlier orphan", []string{hookSnapshotOrphan, hookSnapshotForeign}, orphan, ""},
		{"missing table diagnosed before orphan", []string{hookSnapshotOrphan}, orphan, "missing managed table"},
		{"orphan diagnosed after table seen", []string{hookSnapshotOrphan, hookSnapshotTable}, orphan, "rule has no managed chain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := hookSnapshot(t, tc.objects...)
			var wantErr error = ErrNFTForeignTable
			wantText := "nft table ip keenproxy is not owned by KeenProxy"
			if tc.detail != "" {
				wantErr = errNFTUnsupportedOutput
				wantText = "unrecognized nft JSON: " + tc.detail
			}
			if !errors.Is(err, wantErr) || err.Error() != wantText {
				t.Errorf("error = %v; want %q (wrapping %v)", err, wantText, wantErr)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("partial hooks = %+v; want %+v", got, tc.want)
			}
		})
	}
}
