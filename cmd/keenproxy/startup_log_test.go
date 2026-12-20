package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStartupLogPrivacy(t *testing.T) {
	const private = "fixture123"
	t.Setenv("KEENPROXY_FW4_EVENTS", "")
	t.Setenv("KEENPROXY_STARTUP_STATE_FILE", "")
	for _, tc := range []struct {
		name, reason string
		badYAML      bool
		startupState bool
	}{
		{name: "load", reason: "invalid YAML fields or values", badYAML: true},
		{name: "activation", reason: "publish rule sets"},
		{name: "activation startup state", reason: "publish rule sets", startupState: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := filepath.Join(dir, "config.yaml")
			ruleSets := filepath.Join(dir, private)
			statePath := filepath.Join(dir, "startup-state")
			if tc.startupState {
				t.Setenv("KEENPROXY_STARTUP_STATE_FILE", statePath)
			}
			if tc.badYAML {
				require.NoError(t, os.WriteFile(cfg, []byte("intercept: {tcp_port: "+private+"}\n"), 0o600))
			} else {
				writeAccessConfig(t, cfg, "127.0.0.1:0", filepath.Join(dir, "token"), "br0")
				// Publication fails before any listeners or interception rules are installed.
				require.NoError(t, os.WriteFile(ruleSets, nil, 0o600))
			}
			stdout, stderr, code := runKeenproxy(t, "-config", cfg, "-rule-sets", ruleSets,
				"-arp", filepath.Join(dir, "arp"), "-iptables", filepath.Join(dir, "no-iptables"),
				"-iptables-restore", filepath.Join(dir, "no-iptables-restore"))
			if tc.startupState {
				// This checks only final marker absence, not async callback execution.
				_, err := os.Lstat(statePath)
				require.ErrorIs(t, err, os.ErrNotExist, "startup state marker after failed activation")
			}
			require.Equal(t, 1, code, "stdout %q, stderr %q", stdout, stderr)
			require.Empty(t, stdout, "exit %d, stderr %q", code, stderr)
			require.Contains(t, stderr, tc.reason, "exit %d, stdout %q", code, stdout)
			require.NotContains(t, stderr, private, "exit %d, stdout %q", code, stdout)
			journals := []string{"system.jsonl"}
			if !tc.badYAML {
				journals = append(journals, "audit.jsonl")
			}
			for _, name := range journals {
				raw, err := os.ReadFile(filepath.Join(dir, "journal", name))
				if assert.NoError(t, err, "%s", name) {
					assert.Contains(t, string(raw), tc.reason, "%s", name)
					assert.NotContains(t, string(raw), private, "%s", name)
				}
			}
		})
	}
}

func TestCLILoadLogPrivacy(t *testing.T) {
	const private = "fixture123"
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(cfg, []byte("intercept: {tcp_port: "+private+"}\n"), 0o600))
	for _, action := range []string{"-dry-run", "-key", "-url"} {
		t.Run(action, func(t *testing.T) {
			stdout, stderr, code := runKeenproxy(t, "-config", cfg, action)
			require.Equal(t, 1, code, "stdout %q, stderr %q", stdout, stderr)
			require.Empty(t, stdout, "exit %d, stderr %q", code, stderr)
			require.Contains(t, stderr, "load configuration: invalid YAML fields or values", "exit %d, stdout %q", code, stdout)
			require.NotContains(t, stderr, private, "exit %d, stdout %q", code, stdout)
		})
	}
	stdout, stderr, code := runKeenproxy(t, "-config", cfg, "-dry-run", "-show-sensitive")
	require.Equal(t, 1, code, "explicit disclosure: stdout %q, stderr %q", stdout, stderr)
	require.Empty(t, stdout, "explicit disclosure: stderr %q", stderr)
	require.Contains(t, stderr, private, "explicit disclosure: stdout %q", stdout)
}
