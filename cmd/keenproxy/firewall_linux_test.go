//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestNFTCheckRejectsConflictingPolicyRoute(t *testing.T) {
	if os.Getenv("KEENPROXY_TEST_NFT_KERNEL") != "1" {
		t.Skip("requires iproute2 and NET_ADMIN in a disposable network namespace")
	}
	run := func(name string, args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v: %s", name, args, err, out)
		}
		return string(out)
	}
	run("ip", "-4", "route", "add", "blackhole", "default", "table", "121")
	t.Cleanup(func() {
		if out, err := exec.Command("ip", "-4", "route", "del", "blackhole", "default", "table", "121").CombinedOutput(); err != nil {
			t.Errorf("remove test route: %v: %s", err, out)
		}
	})
	// The conflicting default occupies the same kernel slot as the desired
	// local /0, even though no matching policy rule exists yet.
	beforeRoute := run("ip", "-4", "route", "show", "table", "121")
	beforeRules := run("ip", "-4", "rule", "show")
	dir := t.TempDir()
	// Isolate the CLI route check from the already-tested nft preflight.
	nft := `#!/bin/sh
case "$*" in
  '-j -a list tables') printf '%s\n' '{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}}]}' ;;
  '-c -f -') while IFS= read -r line; do :; done ;;
  *) exit 99 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(nft), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	path, rules := filepath.Join(dir, "config.yaml"), filepath.Join(dir, "rules")
	raw := "firewall: {backend: nftables}\nintercept: {mode: tproxy, fwmark: 16384, route_table: 121}\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := runKeenproxy(t, "-check-nft", "-config", path, "-rule-sets", rules)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "TPROXY policy routing") || !strings.Contains(stderr, "table 121") {
		t.Errorf("check-nft exit=%d, stdout=%q, stderr=%q; want route conflict", code, stdout, stderr)
	}
	if run("ip", "-4", "route", "show", "table", "121") != beforeRoute || run("ip", "-4", "rule", "show") != beforeRules {
		t.Error("check-nft changed routing state")
	}
	assertUntouched(t, path, raw)
	assertAbsent(t, rules)
}
