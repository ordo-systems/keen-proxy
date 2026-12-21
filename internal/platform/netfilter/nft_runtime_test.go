package netfilter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type nftTestCall struct {
	args  string
	input string
}

type nftTestRunner struct {
	out          map[string]string
	errs         map[string]error
	calls        []nftTestCall
	rejectTProxy error
}

func (r *nftTestRunner) Capture(_ context.Context, name string, args ...string) ([]byte, error) {
	key := name + " " + strings.Join(args, " ")
	r.calls = append(r.calls, nftTestCall{args: key})
	return []byte(r.out[key]), r.errs[key]
}

func (r *nftTestRunner) Run(_ context.Context, input string, name string, args ...string) error {
	key := name + " " + strings.Join(args, " ")
	r.calls = append(r.calls, nftTestCall{args: key, input: input})
	if key == "nft -c -f -" && r.rejectTProxy != nil && strings.Contains(input, " tproxy to ") {
		return r.rejectTProxy
	}
	return r.errs[key]
}

const (
	nftTestInventory      = "nft -j -a list tables"
	nftTestPlainInventory = "nft list tables"
	nftTestText           = "nft -a list table ip keenproxy"
	nftTestLive           = "nft -j -a -s list table ip keenproxy"
	nftTestFW4Inventory   = `{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}}]}`
	nftTestOwnedInventory = `{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}},{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"keenproxy-managed-v1"}}]}`
	nftTestForeign        = `{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}},{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"administrator-owned"}}]}`
)

func TestNFTTablePresent(t *testing.T) {
	const matchingInventory = "table inet fw4\ntable ip keenproxy\n"
	noJSON := errors.New("nft built without JSON support")
	queryFailed := errors.New("nft table query failed")
	for _, tc := range []struct {
		name, inventory, text string
		runErr, detailErr     error
		wantErr               error
		present               bool
	}{
		{name: "absent on nojson build", inventory: "table inet fw4\ntable ip keenproxy_scope\ntable inet keenproxy\n"},
		{name: "owned on nojson build", inventory: matchingInventory, text: "table ip keenproxy { # handle 42\n\tcomment \"keenproxy-managed-v1\"\n}\n", present: true},
		{name: "foreign on nojson build", inventory: matchingInventory, text: "table ip keenproxy { # handle 42\n\tcomment \"administrator-owned\"\n}\n", wantErr: ErrNFTForeignTable},
		{name: "foreign comment on a rule", inventory: matchingInventory, text: "table ip keenproxy { # handle 42\n\tchain admin {\n\t\taccept comment \"keenproxy-managed-v1\" # handle 99\n\t}\n}\n", wantErr: ErrNFTForeignTable},
		{name: "kernel query failed", runErr: queryFailed, wantErr: queryFailed},
		{name: "ownership query failed", inventory: matchingInventory, detailErr: queryFailed, wantErr: queryFailed},
		{name: "nft not installed", runErr: &exec.Error{Name: "nft", Err: exec.ErrNotFound}, wantErr: exec.ErrNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &nftTestRunner{
				out:  map[string]string{nftTestPlainInventory: tc.inventory, nftTestText: tc.text},
				errs: map[string]error{nftTestPlainInventory: tc.runErr, nftTestText: tc.detailErr, nftTestInventory: noJSON},
			}
			f := &Firewall{Run: r}
			got, err := f.NFTTablePresent(context.Background())
			require.Equal(t, tc.present, got)
			if tc.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.wantErr)
			}
			want := []nftTestCall{{args: nftTestPlainInventory}}
			if tc.text != "" || tc.detailErr != nil {
				want = append(want, nftTestCall{args: nftTestText})
			}
			require.Equal(t, want, r.calls, "legacy presence used unexpected queries")
			r.calls = nil
			require.ErrorIs(t, f.PreflightNFT(context.Background(), nftRuntimeTestPlan()), noJSON, "native preflight without JSON")
		})
	}
}

func nftRuntimeTestPlan() Plan {
	return Plan{Backend: model.FirewallBackendNFTables, Mode: model.InterceptRedirect, Interfaces: []string{"br-lan"}, TCPPort: 19080, DNSPort: 1053}
}

func TestNFTApplyTransactions(t *testing.T) {
	checkFailure := errors.New("validation failed")
	applyFailure := errors.New("transaction failed")
	for _, tc := range []struct {
		name, inventory, prefix string
		errs                    map[string]error
		wantErr                 error
		wantCheck, wantApply    bool
	}{
		{name: "absent", inventory: nftTestFW4Inventory, wantCheck: true, wantApply: true},
		{name: "replace by handle", inventory: nftTestOwnedInventory, prefix: "delete table ip handle 42\n", wantCheck: true, wantApply: true},
		{name: "foreign", inventory: nftTestForeign, wantErr: ErrNFTForeignTable},
		{name: "bad check", inventory: nftTestOwnedInventory, prefix: "delete table ip handle 42\n", errs: map[string]error{"nft -c -f -": checkFailure}, wantErr: checkFailure, wantCheck: true},
		{name: "kernel rejects commit", inventory: nftTestFW4Inventory, errs: map[string]error{"nft -f -": applyFailure}, wantErr: applyFailure, wantCheck: true, wantApply: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &nftTestRunner{out: map[string]string{nftTestInventory: tc.inventory}, errs: tc.errs}
			f := &Firewall{Run: r}
			err := f.Apply(context.Background(), nftRuntimeTestPlan())
			if tc.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.wantErr)
			}
			want := []string{nftTestInventory}
			if tc.wantCheck {
				want = append(want, "nft -c -f -")
				require.GreaterOrEqual(t, len(r.calls), 2, "no validation command: %v", r.calls)
				input := r.calls[1].input
				require.True(t, strings.HasPrefix(input, tc.prefix+"create table ip keenproxy {"), "check is not scoped to the expected exclusive create/replacement: %q", input)
				require.NotContains(t, input, "delete table ip keenproxy", "check is not scoped to the expected exclusive create/replacement: %q", input)
			}
			if tc.wantApply {
				want = append(want, "nft -f -")
				require.GreaterOrEqual(t, len(r.calls), 3, "would commit a different batch from the one validated")
				require.Equal(t, r.calls[1].input, r.calls[2].input, "would commit a different batch from the one validated")
			}
			var got []string
			for _, call := range r.calls {
				got = append(got, call.args)
			}
			require.Equal(t, want, got, "commands")
		})
	}
}

func TestNFTTProxyCapability(t *testing.T) {
	unsupported := errors.New("kernel lacks nft_tproxy")
	for _, tc := range []struct {
		name                               string
		sources, ingress, apply, wantProbe bool
		wantErr                            error
	}{
		{name: "preflight without sources", ingress: true, wantProbe: true, wantErr: unsupported},
		{name: "preflight without ingress", sources: true, wantProbe: true, wantErr: unsupported},
		{name: "apply on unsupported kernel", apply: true, wantProbe: true, wantErr: unsupported},
		{name: "apply without sources", ingress: true, apply: true, wantProbe: true},
		{name: "ordinary preflight", sources: true, ingress: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := nftRuntimeTestPlan()
			p.Mode, p.UDPPort, p.FWMark = model.InterceptTProxy, 7902, 0x2400
			if tc.sources {
				p.Sources = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
			}
			if !tc.ingress {
				p.Interfaces = nil
			}
			r := &nftTestRunner{out: map[string]string{nftTestInventory: nftTestOwnedInventory}, rejectTProxy: tc.wantErr}
			f := &Firewall{Run: r}
			check := f.PreflightNFT
			if tc.apply {
				check = f.Apply
			}
			err := check(t.Context(), p)
			if tc.wantErr == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, tc.wantErr)
			}

			const validate, commit = "nft -c -f -", "nft -f -"
			const expression = " tproxy to 127.0.0.1:7902 "
			want := []string{nftTestInventory, validate}
			if tc.wantProbe {
				want = append(want, validate)
			}
			if tc.apply && tc.wantErr == nil {
				want = append(want, commit)
			}
			var got []string
			for _, call := range r.calls {
				got = append(got, call.args)
			}
			require.Equal(t, want, got, "commands")

			actual := r.calls[1].input
			require.True(t, strings.HasPrefix(actual, "delete table ip handle 42\n"), "unexpected transaction checked: %s", actual)
			if tc.wantProbe {
				require.NotContains(t, actual, expression, "unexpected transaction checked: %s", actual)
			} else {
				require.Contains(t, actual, expression, "unexpected transaction checked: %s", actual)
			}
			if tc.wantProbe {
				probe := r.calls[2].input
				require.True(t, strings.HasPrefix(probe, actual), "probe did not extend the checked replacement transaction with TPROXY: %s", probe)
				require.Contains(t, probe[len(actual):], expression, "probe did not extend the checked replacement transaction with TPROXY: %s", probe)
			}
			if got[len(got)-1] == commit {
				require.Equal(t, actual, r.calls[len(got)-1].input, "commit changed the checked transaction or included the probe rule")
			}
		})
	}
}

// This fixture has no participating application clients: TCP and QUIC hooks
// must still exist, while only DNS has interception rules.
const nftTestInstalled = `{"nftables":[
  {"metainfo":{"version":"1.0.6","json_schema_version":1}},
  {"table":{"family":"ip","name":"keenproxy","handle":42}},
  {"chain":{"family":"ip","table":"keenproxy","name":"dns","type":"nat","hook":"prerouting","prio":-99,"policy":"accept","handle":1}},
  {"chain":{"family":"ip","table":"keenproxy","name":"tcp_redirect","type":"nat","hook":"prerouting","prio":-98,"policy":"accept","handle":8}},
  {"chain":{"family":"ip","table":"keenproxy","name":"quic_guard","type":"filter","hook":"forward","prio":-5,"policy":"accept","handle":9}},
  {"rule":{"family":"ip","table":"keenproxy","chain":"dns","handle":2,"expr":[{"match":{"op":"==","left":{"ct":{"key":"direction"}},"right":"reply"}},{"return":null}]}},
  {"rule":{"family":"ip","table":"keenproxy","chain":"dns","handle":3,"expr":[{"match":{"op":"in","left":{"ct":{"key":"status"}},"right":"dnat"}},{"return":null}]}},
  {"rule":{"family":"ip","table":"keenproxy","chain":"dns","handle":5,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-lan"}},{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":["tcp","udp"]}}},{"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":53}},{"redirect":{"port":1053}}]}}
]}`

func TestNFTStatusReadsLiveHooksAndRules(t *testing.T) {
	active := map[string]bool{"dns": true, "tcp_redirect": true, "quic_guard": true}
	for _, tc := range []struct {
		name, inventory, live string
		present               bool
		inactive              []string
		wantReason            string
	}{
		{name: "active", inventory: nftTestOwnedInventory, live: nftTestInstalled, present: true},
		{name: "numeric L4 protocol set", inventory: nftTestOwnedInventory, live: strings.Replace(nftTestInstalled, `["tcp","udp"]`, `[6,17]`, 1), present: true},
		{name: "wrong numeric L4 protocol", inventory: nftTestOwnedInventory, live: strings.Replace(nftTestInstalled, `["tcp","udp"]`, `[6,1]`, 1), present: true, inactive: []string{"dns"}, wantReason: "nft_hook_drift"},
		{name: "absent", inventory: nftTestFW4Inventory, inactive: []string{"dns", "quic_guard", "tcp_redirect"}, wantReason: "missing_table"},
		{name: "empty", inventory: nftTestOwnedInventory, live: `{"nftables":[{"table":{"family":"ip","name":"keenproxy","handle":42}}]}`, present: true, inactive: []string{"dns", "quic_guard", "tcp_redirect"}, wantReason: "nft_hook_drift"},
		{name: "wrong priority", inventory: nftTestOwnedInventory, live: strings.Replace(nftTestInstalled, `"prio":-98`, `"prio":-100`, 1), present: true, inactive: []string{"tcp_redirect"}, wantReason: "nft_hook_drift"},
		{name: "wrong port at same rule count", inventory: nftTestOwnedInventory, live: strings.Replace(nftTestInstalled, `"port":1053`, `"port":1054`, 1), present: true, inactive: []string{"dns"}, wantReason: "nft_hook_drift"},
		{name: "wrong interface at same rule count", inventory: nftTestOwnedInventory, live: strings.Replace(nftTestInstalled, `"br-lan"`, `"wan"`, 1), present: true, inactive: []string{"dns"}, wantReason: "nft_hook_drift"},
		{name: "dormant", inventory: nftTestOwnedInventory, live: strings.Replace(nftTestInstalled, `"handle":42`, `"handle":42,"flags":["dormant"]`, 1), present: true, inactive: []string{"dns", "quic_guard", "tcp_redirect"}, wantReason: "nft_hook_drift"},
		{name: "unknown JSON schema", inventory: nftTestOwnedInventory, live: strings.Replace(nftTestInstalled, `"json_schema_version":1`, `"json_schema_version":2`, 1), present: true, inactive: []string{"dns", "quic_guard", "tcp_redirect"}, wantReason: "nft_output_unsupported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &nftTestRunner{out: map[string]string{nftTestInventory: tc.inventory, nftTestLive: tc.live}}
			f := &Firewall{Run: r}
			ctx, plan := context.Background(), nftRuntimeTestPlan()
			want := map[string]bool{}
			for name, ready := range active {
				want[name] = ready
			}
			for _, name := range tc.inactive {
				want[name] = false
			}
			present, hooks, err := f.NFTStatus(ctx, plan)
			require.Equal(t, tc.present, present)
			require.Equal(t, want, hooks)
			if tc.wantReason == "nft_output_unsupported" {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			failure := f.Check(ctx, plan)
			if tc.wantReason == "" {
				require.Nil(t, failure)
			} else {
				require.NotNil(t, failure)
				require.Equal(t, tc.wantReason, failure.Reason)
			}
			for _, call := range r.calls {
				require.Contains(t, []string{nftTestInventory, nftTestLive}, call.args, "status is not read-only: %+v", call)
			}
		})
	}
}

func TestNFTRulesMatchRedirectPort(t *testing.T) {
	for _, tc := range []struct {
		name, renderedPort, livePort string
		want                         bool
	}{
		{"range", "7901-7932", `{"range":[7901,7932]}`, true},
		{"wrong end", "7901-7932", `{"range":[7901,7931]}`, false},
		{"wrong start", "7901-7932", `{"range":[7902,7932]}`, false},
		{"narrowed to single port", "7901-7932", `7901`, false},
		{"single port", "65535", `65535`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := []string{"meta l4proto tcp redirect to :" + tc.renderedPort}
			var live [][]nftExpr
			require.NoError(t, json.Unmarshal([]byte(`[[{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":6}},{"redirect":{"port":`+tc.livePort+`}}]]`), &live))
			matched, err := nftRulesMatch(want, live)
			require.NoError(t, err, "match %v with live port %s", want, tc.livePort)
			require.Equal(t, tc.want, matched, "match %v with live port %s", want, tc.livePort)
		})
	}
}

func TestNFTPreflightAndDetach(t *testing.T) {
	ctx := context.Background()
	r := &nftTestRunner{out: map[string]string{nftTestInventory: nftTestOwnedInventory}}
	f := &Firewall{Run: r}
	require.NoError(t, f.PreflightNFT(ctx, nftRuntimeTestPlan()))
	require.Len(t, r.calls, 2)
	require.Equal(t, "nft -c -f -", r.calls[1].args)

	r.calls = nil
	require.NoError(t, f.Detach(ctx, Plan{Backend: model.FirewallBackendNFTables}))
	require.Len(t, r.calls, 2)
	require.Equal(t, nftTestCall{args: "nft -f -", input: "delete table ip handle 42\n"}, r.calls[1])

	r.calls = nil
	r.out[nftTestInventory] = `{"nftables":[{"table":{"family":"ip","name":"unrelated","handle":7}}]}`
	require.NoError(t, f.Remove(ctx, Plan{Backend: model.FirewallBackendNFTables}))
	require.Len(t, r.calls, 1)
	require.Error(t, f.PreflightNFT(ctx, nftRuntimeTestPlan()))
	require.Len(t, r.calls, 2)
}

func TestNFTBatchApplicationOrderAndStatus(t *testing.T) {
	prefix := netip.MustParsePrefix
	addr := netip.MustParseAddr
	p := Plan{
		Mode:       model.InterceptTProxy,
		Interfaces: []string{"lan-b", "lan-a"},
		DNSPort:    5354, TCPPort: 7901, UDPPort: 7902, FWMark: 0x2400,
		Bypass:            []netip.Prefix{prefix("203.0.113.72/26")},
		ProtectedPrefixes: []netip.Prefix{prefix("203.0.113.9/27")},
		Excluded:          []netip.Addr{addr("192.0.2.18")},
		ExcludedIngress:   []IngressSource{{IP: addr("198.51.100.35"), Interface: "lan-a"}},
		SourcesIngress:    []IngressSource{{IP: addr("192.0.2.55"), Interface: "lan-a"}},
		Sources:           []netip.Prefix{prefix("192.0.2.19/28"), prefix("198.51.100.35/28")},
		InterceptionBypass: []model.BypassMatch{
			{Protocol: "tcp", Source: prefix("192.0.2.20/32"), Destination: prefix("203.0.113.145/32")},
			{Interface: "lan-a", Protocol: "udp", Source: prefix("198.51.100.36/32"), Destination: prefix("203.0.113.146/32")},
			{Interface: "lan-b", Protocol: "tcp", Source: prefix("192.0.2.21/32"), Destination: prefix("203.0.113.147/32")},
			{Protocol: "udp", Source: prefix("198.51.100.37/32"), Destination: prefix("203.0.113.148/32")},
		},
	}
	empty := p
	empty.Sources, empty.SourcesIngress = nil, nil

	const (
		tcpHook   = "{ type nat hook prerouting priority -98; policy accept; }\n"
		udpHook   = "{ type filter hook prerouting priority -97; policy accept; }\n"
		quicHook  = "{ type filter hook forward priority -5; policy accept; }\n"
		conntrack = `ct direction reply return
ct status dnat return
`
		interceptionReturns = `fib daddr type local return
ip daddr 203.0.113.64/26 return
`
		commonReturns = `ip daddr 203.0.113.0/27 return
ip saddr 192.0.2.18 return
iifname "lan-a" ip saddr 198.51.100.35 return
`
		tcpReturns = `tcp dport 53 return
ip saddr 192.0.2.20/32 ip daddr 203.0.113.145/32 return
iifname "lan-b" ip saddr 192.0.2.21/32 ip daddr 203.0.113.147/32 return
`
		udpReturns = `udp dport { 53, 443 } return
iifname "lan-a" ip saddr 198.51.100.36/32 ip daddr 203.0.113.146/32 return
ip saddr 198.51.100.37/32 ip daddr 203.0.113.148/32 return
`
		participantRules = `iifname "lan-a" ip saddr 192.0.2.55 ACTION
iifname "lan-b" ip saddr 192.0.2.16/28 ACTION
iifname "lan-b" ip saddr 198.51.100.32/28 ACTION
iifname "lan-a" ip saddr 192.0.2.16/28 ACTION
iifname "lan-a" ip saddr 198.51.100.32/28 ACTION
`
	)
	t.Run("with participants", func(t *testing.T) {
		batch, err := p.NFTBatch()
		require.NoError(t, err)
		for _, tc := range []struct {
			name, want string
		}{
			{"tcp_redirect", tcpHook + conntrack + interceptionReturns + commonReturns + tcpReturns +
				strings.ReplaceAll(participantRules, "ACTION", "meta l4proto tcp redirect to :7901-7932")},
			{"udp_tproxy", udpHook + conntrack + interceptionReturns + commonReturns + udpReturns +
				strings.ReplaceAll(participantRules, "ACTION", "meta l4proto udp tproxy to 127.0.0.1:7902 meta mark set meta mark | 0x2400 accept")},
			{"quic_guard", quicHook + conntrack + commonReturns +
				strings.ReplaceAll(participantRules, "ACTION", "udp dport 443 reject with icmp type port-unreachable")},
		} {
			assert.Equal(t, tc.want, nftTestChain(t, batch, tc.name), "%s rendered", tc.name)
		}
	})
	t.Run("without participants", func(t *testing.T) {
		batch, err := empty.NFTBatch()
		require.NoError(t, err)
		for _, tc := range []struct {
			name, hook string
		}{
			{"tcp_redirect", tcpHook},
			{"udp_tproxy", udpHook},
			{"quic_guard", quicHook},
		} {
			assert.Equal(t, tc.hook, nftTestChain(t, batch, tc.name), "%s rendered rules without participants", tc.name)
		}
	})
	t.Run("one ingress participant", func(t *testing.T) {
		ingressOnly := Plan{
			Mode:           model.InterceptRedirect,
			TCPPort:        65535,
			SourcesIngress: []IngressSource{{IP: addr("192.0.2.55"), Interface: "lan-a"}},
		}
		batch, err := ingressOnly.NFTBatch()
		require.NoError(t, err)
		want := tcpHook + conntrack + "fib daddr type local return\n" + "tcp dport 53 return\n" +
			"iifname \"lan-a\" ip saddr 192.0.2.55 meta l4proto tcp redirect to :65535\n"
		assert.Equal(t, want, nftTestChain(t, batch, "tcp_redirect"), "tcp_redirect rendered")
	})
	t.Run("stale live application rules", func(t *testing.T) {
		dnsPrio, tcpPrio, udpPrio, quicPrio := -99, -98, -97, -5
		staleRule := [][]nftExpr{{{"return": nil}}}
		live := nftLiveHooks{
			chains: map[string]nftLiveChain{
				"dns":          {Type: "nat", Hook: "prerouting", Prio: &dnsPrio, Policy: "accept"},
				"tcp_redirect": {Type: "nat", Hook: "prerouting", Prio: &tcpPrio, Policy: "accept"},
				"udp_tproxy":   {Type: "filter", Hook: "prerouting", Prio: &udpPrio, Policy: "accept"},
				"quic_guard":   {Type: "filter", Hook: "forward", Prio: &quicPrio, Policy: "accept"},
			},
			rules: map[string][][]nftExpr{
				"tcp_redirect": staleRule, "udp_tproxy": staleRule, "quic_guard": staleRule,
			},
		}
		for _, fixture := range []struct {
			name string
			plan Plan
		}{{"with participants", p}, {"without participants", empty}} {
			t.Run(fixture.name, func(t *testing.T) {
				wantChains, err := fixture.plan.nftChains()
				require.NoError(t, err)
				for _, tc := range []struct {
					exact bool
					want  map[string]bool
				}{
					{true, map[string]bool{"dns": false, "tcp_redirect": false, "udp_tproxy": false, "quic_guard": false}},
					{false, map[string]bool{"dns": false, "tcp_redirect": true, "udp_tproxy": true, "quic_guard": true}},
				} {
					got := make(map[string]bool)
					err := live.markActive(wantChains, got, tc.exact)
					assert.NoError(t, err, "exact=%t hook status", tc.exact)
					assert.Equal(t, tc.want, got, "exact=%t hook status", tc.exact)
				}
			})
		}
	})
}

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
	require.NoError(t, json.Unmarshal([]byte("["+strings.Join(objects, ",")+"]"), &raw))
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
			if tc.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.Same(t, tc.wantErr, err)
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
			require.NoError(t, err)
			require.Equal(t, want, got)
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
			wantErr := ErrNFTForeignTable
			wantText := "nft table ip keenproxy is not owned by KeenProxy"
			if tc.detail != "" {
				wantErr = errNFTUnsupportedOutput
				wantText = "unrecognized nft JSON: " + tc.detail
			}
			assert.ErrorIs(t, err, wantErr)
			assert.EqualError(t, err, wantText)
			assert.Equal(t, tc.want, got, "partial hooks")
		})
	}
}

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
			assert.Equal(t, tc.present, present)
			assert.Equal(t, tc.hooks, hooks)
			if tc.cause != nil {
				assert.ErrorIs(t, err, tc.cause)
			}
			if tc.diagnostic != "" {
				assert.ErrorContains(t, err, tc.diagnostic)
			}
			if tc.cause == nil && tc.diagnostic == "" {
				assert.NoError(t, err)
			}
			assert.Equal(t, tc.calls, r.calls, "status queries")
			r.calls = nil
			var want *CheckFailure
			if tc.checkReason != "" {
				want = &CheckFailure{Table: "ip keenproxy", Chain: tc.chain, ExitCode: -1, Reason: tc.checkReason}
				if err != nil {
					want.Error = err.Error()
				}
			}
			assert.Equal(t, want, f.Check(t.Context(), plan))
			assert.Equal(t, tc.calls, r.calls, "Check queries")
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
				assert.True(t, present)
				assert.Equal(t, want, hooks)
				assert.NoError(t, err)
				commands := []nftTestCall{{args: "nft -j -a list tables"}, {args: "nft -j -a -s list table ip keenproxy"}}
				assert.Equal(t, commands, r.calls, "queries")
			})
		}
	}
}
