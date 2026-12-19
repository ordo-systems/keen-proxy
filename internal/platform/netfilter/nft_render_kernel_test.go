package netfilter

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestNFTBatchKernel is opt-in and always creates a private Linux network
// namespace. Check the installed kernel objects: nft -c alone cannot do that.
func TestNFTBatchKernel(t *testing.T) {
	if os.Getenv("KEENPROXY_TEST_NFT_KERNEL") != "1" {
		t.Skip("requires nftables and permission to unshare a Linux network namespace")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "generated.nft")
	p := nftRendererFixture()
	p.BlockEncryptedDNS = true
	p.DNSPort = 853
	batch, err := p.NFTBatch()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(batch), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "unshare", "--net", "--", "sh", "-ec", `
		nft add table inet fw4
		nft -c -f generated.nft
		if nft list table ip keenproxy >/dev/null 2>&1; then
			echo "nft -c unexpectedly installed the table" >&2
			exit 1
		fi
		nft -f generated.nft
		nft list table ip keenproxy > installed.nft
		grep -Eq '^[[:space:]]+comment "keenproxy-managed-v1"$' installed.nft
		nft -n -a -j list table ip keenproxy > before.json
		if nft -f generated.nft > duplicate.log 2>&1; then
			echo "exclusive create unexpectedly replaced an existing table" >&2
			exit 1
		fi
		nft -n -a -j list table ip keenproxy > after.json
		cmp before.json after.json
		nft list table inet fw4 >/dev/null
	`)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft in private namespace: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "after.json"))
	if err != nil {
		t.Fatal(err)
	}
	type nftObject struct {
		Name, Chain, Hook, Type, Policy string
		Prio                            int
		Expr                            []json.RawMessage
	}
	var dump struct {
		NFTables []struct{ Chain, Rule *nftObject }
	}
	if err := json.Unmarshal(raw, &dump); err != nil {
		t.Fatal(err)
	}
	hooks := map[string]nftObject{}
	rules := map[string]int{}
	originalPorts := map[int]int{}
	for _, entry := range dump.NFTables {
		switch {
		case entry.Chain != nil:
			hooks[entry.Chain.Name] = *entry.Chain
		case entry.Rule != nil && len(entry.Rule.Expr) != 0:
			rules[entry.Rule.Chain]++
			for _, expr := range entry.Rule.Expr {
				if bytes.Contains(expr, []byte(`"proto-dst"`)) {
					var match struct{ Match struct{ Right int } }
					if err := json.Unmarshal(expr, &match); err != nil {
						t.Fatalf("nft did not type %s original port as a number: %s", entry.Rule.Chain, expr)
					}
					originalPorts[match.Match.Right]++
				}
			}
		}
	}
	for _, want := range []struct {
		name, kind, hook string
		priority, rules  int
	}{
		{"dns", "nat", "prerouting", -99, 6},
		{"tcp_redirect", "nat", "prerouting", -98, 11},
		{"udp_tproxy", "filter", "prerouting", -97, 11},
		{"quic_guard", "filter", "forward", -5, 8},
		{"dns_guard_input", "filter", "input", -5, 12},
		{"dns_guard_forward", "filter", "forward", -6, 8},
	} {
		got := hooks[want.name]
		if got.Type != want.kind || got.Hook != want.hook || got.Prio != want.priority || got.Policy != "accept" || rules[want.name] != want.rules {
			t.Errorf("%s installed as %s/%s/%d policy %s with %d rules; want %s/%s/%d accept with %d rules",
				want.name, got.Type, got.Hook, got.Prio, got.Policy, rules[want.name], want.kind, want.hook, want.priority, want.rules)
		}
	}
	if len(hooks) != 6 {
		t.Errorf("installed %d hooks, want 6", len(hooks))
	}
	if originalPorts[53] != 4 || originalPorts[853] != 8 || len(originalPorts) != 2 {
		t.Errorf("unexpected installed original destination ports: %v", originalPorts)
	}
	t.Logf("installed owned table and rules: %v; numeric original port matches: %v", rules, originalPorts)
}
