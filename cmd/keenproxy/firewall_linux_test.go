//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNFTCheckRejectsConflictingPolicyRoute(t *testing.T) {
	if os.Getenv("KEENPROXY_TEST_NFT_KERNEL") != "1" {
		t.Skip("requires iproute2 and NET_ADMIN in a disposable network namespace")
	}
	run := func(name string, args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), name, args...).CombinedOutput()
		require.NoError(t, err, "%s %v: %s", name, args, out)
		return string(out)
	}
	run("ip", "-4", "route", "add", "blackhole", "default", "table", "121")
	t.Cleanup(func() {
		out, err := exec.Command("ip", "-4", "route", "del", "blackhole", "default", "table", "121").CombinedOutput()
		assert.NoError(t, err, "remove test route: %s", out)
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
	require.NoError(t, os.WriteFile(filepath.Join(dir, "nft"), []byte(nft), 0o700))
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	path, rules := filepath.Join(dir, "config.yaml"), filepath.Join(dir, "rules")
	raw := "firewall: {backend: nftables}\nintercept: {mode: tproxy, fwmark: 16384, route_table: 121}\n"
	require.NoError(t, os.WriteFile(path, []byte(raw), 0o600))
	stdout, stderr, code := runKeenproxy(t, "-check-nft", "-config", path, "-rule-sets", rules)
	assert.Equal(t, 1, code, "check-nft stdout=%q stderr=%q; want route conflict", stdout, stderr)
	assert.Empty(t, stdout, "check-nft stderr=%q; want route conflict", stderr)
	assert.Contains(t, stderr, "TPROXY policy routing", "check-nft want route conflict")
	assert.Contains(t, stderr, "table 121", "check-nft want route conflict")
	assert.Equal(t, beforeRoute, run("ip", "-4", "route", "show", "table", "121"), "check-nft changed routing state")
	assert.Equal(t, beforeRules, run("ip", "-4", "rule", "show"), "check-nft changed routing state")
	assertUntouched(t, path, raw)
	assertAbsent(t, rules)
}
