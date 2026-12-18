package netfilter

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

func TestNFTStatusInspectionStages(t *testing.T) {
	const scope = `{"table":{"family":"ip","name":"keenproxy_scope","handle":5}}`
	const withoutComment = `{"table":{"family":"ip","name":"keenproxy","handle":42}}`
	const textOwner = "table ip keenproxy { # handle 42\n\tcomment \"keenproxy-managed-v1\"\n}\n"
	const conflict = "nftables backend cannot run while nft table ip keenproxy_scope exists"
	inventoryWith := func(inventory, object string) string {
		return strings.TrimSuffix(inventory, "]}") + "," + object + "]}"
	}
	queryErr := errors.New("synthetic capture failure")
	inventoryOnly := []nftTestCall{{args: nftTestInventory}}
	ownership := []nftTestCall{{args: nftTestInventory}, {args: nftTestText}}
	snapshot := []nftTestCall{{args: nftTestInventory}, {args: nftTestLive}}
	all := []nftTestCall{{args: nftTestInventory}, {args: nftTestText}, {args: nftTestLive}}
	inactive := map[string]bool{"dns": false, "tcp_redirect": false, "quic_guard": false}
	active := map[string]bool{"dns": true, "tcp_redirect": true, "quic_guard": true}
	for _, tc := range []struct {
		name, inventory, text, live    string
		failedQuery                    string
		invalid, present               bool
		hooks                          map[string]bool
		cause                          error
		diagnostic, checkReason, chain string
		calls                          []nftTestCall
	}{
		{name: "invalid plan before lookup", invalid: true,
			diagnostic: "nftables does not support fake_ip", checkReason: "execution_failed"},
		{name: "inventory command fails", failedQuery: nftTestInventory, hooks: inactive,
			cause: queryErr, diagnostic: "list nft tables", checkReason: "execution_failed", calls: inventoryOnly},
		{name: "invalid inventory", inventory: `{"not_nftables":[]}`, hooks: inactive,
			cause: errNFTUnsupportedOutput, checkReason: "nft_output_unsupported", calls: inventoryOnly},
		{name: "scope conflict reports absent native table", inventory: inventoryWith(nftTestFW4Inventory, scope),
			hooks: inactive, diagnostic: conflict, checkReason: "execution_failed", calls: inventoryOnly},
		{name: "scope conflict precedes ownership and reports presence", inventory: inventoryWith(nftTestForeign, scope),
			present: true, hooks: inactive, diagnostic: conflict, checkReason: "execution_failed", calls: inventoryOnly},
		{name: "absent", inventory: nftTestFW4Inventory, hooks: inactive, checkReason: "missing_table", calls: inventoryOnly},
		{name: "foreign even without fw4", inventory: `{"nftables":[{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"administrator-owned"}}]}`,
			hooks: inactive, cause: ErrNFTForeignTable, checkReason: "nft_foreign_table", calls: inventoryOnly},
		{name: "text ownership capture fails", inventory: inventoryWith(nftTestFW4Inventory, withoutComment), failedQuery: nftTestText,
			hooks: inactive, cause: queryErr, diagnostic: "inspect nft table ownership", checkReason: "execution_failed", calls: ownership},
		{name: "owned without fw4 still probes ownership", inventory: `{"nftables":[` + withoutComment + `]}`, text: textOwner,
			present: true, hooks: inactive, checkReason: "nft_hook_drift", chain: "dns", calls: ownership},
		{name: "snapshot command fails after ownership", inventory: nftTestOwnedInventory, failedQuery: nftTestLive,
			present: true, hooks: inactive, cause: queryErr, diagnostic: "inspect nftables firewall", checkReason: "execution_failed", calls: snapshot},
		{name: "snapshot rejects changed handle", inventory: nftTestOwnedInventory,
			live:    strings.Replace(nftTestInstalled, `"handle":42`, `"handle":43`, 1),
			present: true, hooks: inactive, cause: errNFTUnsupportedOutput, checkReason: "nft_output_unsupported", calls: snapshot},
		{name: "snapshot detects foreign comment despite prior ownership", inventory: nftTestOwnedInventory,
			live:    strings.Replace(nftTestInstalled, `"handle":42`, `"handle":42,"comment":"administrator-owned"`, 1),
			present: true, hooks: inactive, cause: ErrNFTForeignTable, checkReason: "nft_foreign_table", calls: snapshot},
		{name: "text ownership then stateless JSON snapshot", inventory: inventoryWith(nftTestFW4Inventory, withoutComment),
			text: textOwner, live: nftTestInstalled, present: true, hooks: active, calls: all},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &nftTestRunner{
				out:  map[string]string{nftTestInventory: tc.inventory, nftTestText: tc.text, nftTestLive: tc.live},
				errs: map[string]error{tc.failedQuery: queryErr},
			}
			f := &Firewall{Run: r}
			plan := nftRuntimeTestPlan()
			plan.FakeIP = tc.invalid
			present, hooks, err := f.NFTStatus(t.Context(), plan)
			if present != tc.present || !maps.Equal(hooks, tc.hooks) || (hooks == nil) != (tc.hooks == nil) {
				t.Errorf("status = (%t, %v); want (%t, %#v)", present, hooks, tc.present, tc.hooks)
			}
			switch {
			case tc.cause != nil && !errors.Is(err, tc.cause):
				t.Errorf("status error = %v; want cause %v", err, tc.cause)
			case tc.diagnostic != "" && (err == nil || !strings.Contains(err.Error(), tc.diagnostic)):
				t.Errorf("status error = %v; want diagnostic %q", err, tc.diagnostic)
			case tc.cause == nil && tc.diagnostic == "" && err != nil:
				t.Errorf("status error = %v; want nil", err)
			}
			if !slices.Equal(r.calls, tc.calls) {
				t.Errorf("status queries = %v; want %v", r.calls, tc.calls)
			}
			r.calls = nil
			var want *CheckFailure
			if tc.checkReason != "" {
				want = &CheckFailure{Table: "ip keenproxy", Chain: tc.chain, ExitCode: -1, Reason: tc.checkReason}
				if err != nil {
					want.Error = err.Error()
				}
			}
			if got := f.Check(t.Context(), plan); (got == nil) != (want == nil) || got != nil && *got != *want {
				t.Errorf("Check = %+v; want %+v", got, want)
			}
			if !slices.Equal(r.calls, tc.calls) {
				t.Errorf("Check queries = %v; want %v", r.calls, tc.calls)
			}
		})
	}
}

func TestNFTStatusExactAndHookOnly(t *testing.T) {
	const tcpChain = `{"chain":{"family":"ip","table":"keenproxy","name":"tcp_redirect","type":"nat","hook":"prerouting","prio":-98,"policy":"accept","handle":8}}`
	const extraChain = `{"chain":{"family":"ip","table":"keenproxy","name":"extra","type":"nat","hook":"prerouting","prio":-80,"policy":"accept"}}`
	const addedTCPRule = `{"rule":{"family":"ip","table":"keenproxy","chain":"tcp_redirect","expr":[{"return":null}]}}`
	appendObject := func(object string) string { return strings.TrimSuffix(nftTestInstalled, "]}") + "," + object + "]}" }
	dnsSwapped := strings.NewReplacer(
		`"op":"==","left":{"ct":{"key":"direction"}},"right":"reply"`, `"op":"in","left":{"ct":{"key":"status"}},"right":"dnat"`,
		`"op":"in","left":{"ct":{"key":"status"}},"right":"dnat"`, `"op":"==","left":{"ct":{"key":"direction"}},"right":"reply"`,
	).Replace(nftTestInstalled)
	active := map[string]bool{"dns": true, "tcp_redirect": true, "quic_guard": true}
	inactive := map[string]bool{"dns": false, "tcp_redirect": false, "quic_guard": false}
	tcpDrift := map[string]bool{"dns": true, "tcp_redirect": false, "quic_guard": true}
	dnsDrift := map[string]bool{"dns": false, "tcp_redirect": true, "quic_guard": true}
	for _, tc := range []struct {
		name, live      string
		exact, hookOnly map[string]bool
	}{
		{"neighbor rule drift", appendObject(addedTCPRule), tcpDrift, active},
		{"known chain with wrong attributes", strings.Replace(nftTestInstalled, `"prio":-98`, `"prio":-100`, 1), tcpDrift, tcpDrift},
		{"required chain missing", strings.Replace(nftTestInstalled, tcpChain+",", "", 1), tcpDrift, tcpDrift},
		{"DNS rule order differs", dnsSwapped, dnsDrift, dnsDrift},
		{"unexpected chain", appendObject(extraChain), inactive, inactive},
		{"unexpected chain in place of required chain", strings.Replace(nftTestInstalled, tcpChain, extraChain, 1), inactive, inactive},
		{"unexpected object", appendObject(`{"set":{"name":"extra"}}`), inactive, inactive},
	} {
		for _, exact := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/exact=%t", tc.name, exact), func(t *testing.T) {
				r := &nftTestRunner{out: map[string]string{nftTestInventory: nftTestOwnedInventory, nftTestLive: tc.live}}
				f := &Firewall{Run: r}
				status, want := f.NFTStatus, tc.exact
				if !exact {
					status, want = f.NFTHookStatus, tc.hookOnly
				}
				present, hooks, err := status(t.Context(), nftRuntimeTestPlan())
				if !present || !maps.Equal(hooks, want) || err != nil {
					t.Errorf("status = (%t, %v, %v); want (true, %v, nil)", present, hooks, err, want)
				}
				commands := []nftTestCall{{args: "nft -j -a list tables"}, {args: "nft -j -a -s list table ip keenproxy"}}
				if !slices.Equal(r.calls, commands) {
					t.Errorf("queries = %v; want %v", r.calls, commands)
				}
			})
		}
	}
}
