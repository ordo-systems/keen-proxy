package netfilter

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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
			if got != tc.present || !errors.Is(err, tc.wantErr) {
				t.Fatalf("NFTTablePresent = (%v, %v); want (%v, %v)", got, err, tc.present, tc.wantErr)
			}
			want := []nftTestCall{{args: nftTestPlainInventory}}
			if tc.text != "" || tc.detailErr != nil {
				want = append(want, nftTestCall{args: nftTestText})
			}
			if !reflect.DeepEqual(r.calls, want) {
				t.Fatalf("legacy presence used unexpected queries: %v", r.calls)
			}
			r.calls = nil
			if err := f.PreflightNFT(context.Background(), nftRuntimeTestPlan()); !errors.Is(err, noJSON) {
				t.Fatalf("native preflight without JSON error = %v; want %v", err, noJSON)
			}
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
			if err := f.Apply(context.Background(), nftRuntimeTestPlan()); !errors.Is(err, tc.wantErr) {
				t.Fatalf("Apply = %v; want %v", err, tc.wantErr)
			}
			want := []string{nftTestInventory}
			if tc.wantCheck {
				want = append(want, "nft -c -f -")
				if len(r.calls) < 2 {
					t.Fatalf("no validation command: %v", r.calls)
				}
				if input := r.calls[1].input; !strings.HasPrefix(input, tc.prefix+"create table ip keenproxy {") ||
					strings.Contains(input, "delete table ip keenproxy") {
					t.Fatalf("check is not scoped to the expected exclusive create/replacement: %q", input)
				}
			}
			if tc.wantApply {
				want = append(want, "nft -f -")
				if len(r.calls) < 3 || r.calls[2].input != r.calls[1].input {
					t.Fatal("would commit a different batch from the one validated")
				}
			}
			var got []string
			for _, call := range r.calls {
				got = append(got, call.args)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("commands = %v; want %v", got, want)
			}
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
			if err := check(t.Context(), p); !errors.Is(err, tc.wantErr) {
				t.Errorf("error = %v, want %v", err, tc.wantErr)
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
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("commands = %v, want %v", got, want)
			}

			actual := r.calls[1].input
			if !strings.HasPrefix(actual, "delete table ip handle 42\n") ||
				strings.Contains(actual, expression) == tc.wantProbe {
				t.Fatalf("unexpected transaction checked: %s", actual)
			}
			if tc.wantProbe {
				probe := r.calls[2].input
				if !strings.HasPrefix(probe, actual) || !strings.Contains(probe[len(actual):], expression) {
					t.Fatalf("probe did not extend the checked replacement transaction with TPROXY: %s", probe)
				}
			}
			if got[len(got)-1] == commit && r.calls[len(got)-1].input != actual {
				t.Fatal("commit changed the checked transaction or included the probe rule")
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
			if present != tc.present || !reflect.DeepEqual(hooks, want) ||
				(err != nil) != (tc.wantReason == "nft_output_unsupported") {
				t.Fatalf("NFTStatus = (%t, %v, %v); want (%t, %v), reason %q", present, hooks, err, tc.present, want, tc.wantReason)
			}
			failure := f.Check(ctx, plan)
			if tc.wantReason == "" && failure != nil ||
				tc.wantReason != "" && (failure == nil || failure.Reason != tc.wantReason) {
				t.Fatalf("Check = %+v; want reason %q", failure, tc.wantReason)
			}
			for _, call := range r.calls {
				if call.args != nftTestInventory && call.args != nftTestLive {
					t.Fatalf("status is not read-only: %+v", call)
				}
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
			if err := json.Unmarshal([]byte(`[[{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":6}},{"redirect":{"port":`+tc.livePort+`}}]]`), &live); err != nil {
				t.Fatal(err)
			}
			if matched, err := nftRulesMatch(want, live); err != nil || matched != tc.want {
				t.Fatalf("match %v with live port %s = %t, %v; want %t", want, tc.livePort, matched, err, tc.want)
			}
		})
	}
}

func TestNFTPreflightAndDetach(t *testing.T) {
	ctx := context.Background()
	r := &nftTestRunner{out: map[string]string{nftTestInventory: nftTestOwnedInventory}}
	f := &Firewall{Run: r}
	if err := f.PreflightNFT(ctx, nftRuntimeTestPlan()); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 2 || r.calls[1].args != "nft -c -f -" {
		t.Fatalf("preflight executed %v", r.calls)
	}

	r.calls = nil
	if err := f.Detach(ctx, Plan{Backend: model.FirewallBackendNFTables}); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 2 || r.calls[1] != (nftTestCall{args: "nft -f -", input: "delete table ip handle 42\n"}) {
		t.Fatalf("detach executed %v", r.calls)
	}

	r.calls = nil
	r.out[nftTestInventory] = `{"nftables":[{"table":{"family":"ip","name":"unrelated","handle":7}}]}`
	if err := f.Remove(ctx, Plan{Backend: model.FirewallBackendNFTables}); err != nil || len(r.calls) != 1 {
		t.Fatalf("remove with no owned table = %v, calls %v", err, r.calls)
	}
	if err := f.PreflightNFT(ctx, nftRuntimeTestPlan()); err == nil || len(r.calls) != 2 {
		t.Fatalf("preflight without fw4 = %v, calls %v", err, r.calls)
	}
}
