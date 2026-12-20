package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCLIFlagPrecedence pins diagnostic precedence and startup short-circuiting
// only for combinations that return before any configuration or daemon effect.
func TestCLIFlagPrecedence(t *testing.T) {
	t.Setenv("KEENPROXY_STARTUP_STATE_FILE", "")
	t.Setenv("KEENPROXY_FW4_EVENTS", "")
	const (
		nftConflict       = "-check-nft and -verify-nft cannot be combined with other operation modes\n"
		sensitiveRequired = "-show-sensitive requires -dry-run\n"
		autoloadConflict  = "-autoload-update-guard cannot be combined with other operation modes\n"
	)
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "token")
	const token = "synthetic-cli-token\n"
	require.NoError(t, os.WriteFile(tokenPath, []byte(token), 0o600))
	cfg := filepath.Join(dir, "config.yaml")
	writeAccessConfig(t, cfg, "127.0.0.1:0", tokenPath, "lo")
	configRaw, err := os.ReadFile(cfg)
	require.NoError(t, err)
	ruleSets := filepath.Join(dir, "rule-sets")
	arp := filepath.Join(dir, "arp")
	baseArgs := []string{"-config", cfg, "-rule-sets", ruleSets, "-arp", arp}

	cases := []struct {
		name   string
		flags  []string
		stdout string
		stderr string
		code   int
	}{
		{"check and verify nft conflict", []string{"-check-nft", "-verify-nft"}, "", nftConflict, 1},
		{"nft conflict before dry-run dispatch", []string{"-verify-nft", "-dry-run"}, "", nftConflict, 1},
		{"nft conflict before autoload check", []string{"-verify-nft", "-autoload-update-guard"}, "", nftConflict, 1},
		{"nft conflict before show-sensitive error", []string{"-verify-nft", "-show-sensitive", "-key"}, "", nftConflict, 1},
		{"show-sensitive check catches nft without dry-run", []string{"-verify-nft", "-show-sensitive"}, "", sensitiveRequired, 1},
		{"autoload check before startup protocol", []string{"-autoload-update-guard", "-startup-state-protocol"}, "", autoloadConflict, 1},
		{"startup protocol before access conflict", []string{"-startup-state-protocol", "-key", "-url"}, "1\n", "", 0},
		{"nft conflict before url dispatch", []string{"-verify-nft", "-url"}, "", nftConflict, 1},
		{"nft conflict before ui-demo dispatch", []string{"-verify-nft", "-ui-demo"}, "", nftConflict, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append(append([]string(nil), tc.flags...), baseArgs...)
			stdout, stderr, code := runKeenproxy(t, args...)
			require.Equal(t, tc.code, code, "stdout %q stderr %q", stdout, stderr)
			require.Equal(t, tc.stdout, stdout, "code %d stderr %q", code, stderr)
			require.Equal(t, tc.stderr, stderr, "code %d stdout %q", code, stdout)
			assertUntouched(t, tokenPath, token)
			assertUntouched(t, cfg, string(configRaw))
			assertAbsent(t, ruleSets)
			assertAbsent(t, arp)
			assertAbsent(t, filepath.Join(dir, "journal"))
		})
	}
}
