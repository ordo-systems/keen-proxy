package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
				if err := os.WriteFile(cfg, []byte("intercept: {tcp_port: "+private+"}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				writeAccessConfig(t, cfg, "127.0.0.1:0", filepath.Join(dir, "token"), "br0")
				// Publication fails before any listeners or interception rules are installed.
				if err := os.WriteFile(ruleSets, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			stdout, stderr, code := runKeenproxy(t, "-config", cfg, "-rule-sets", ruleSets,
				"-arp", filepath.Join(dir, "arp"), "-iptables", filepath.Join(dir, "no-iptables"),
				"-iptables-restore", filepath.Join(dir, "no-iptables-restore"))
			if tc.startupState {
				// This checks only final marker absence, not async callback execution.
				if _, err := os.Lstat(statePath); err == nil {
					t.Fatal("startup state marker exists after failed activation")
				} else if !os.IsNotExist(err) {
					t.Fatalf("cannot inspect startup state: %v", err)
				}
			}
			if code != 1 || stdout != "" || !strings.Contains(stderr, tc.reason) || strings.Contains(stderr, private) {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
			journals := []string{"system.jsonl"}
			if !tc.badYAML {
				journals = append(journals, "audit.jsonl")
			}
			for _, name := range journals {
				raw, err := os.ReadFile(filepath.Join(dir, "journal", name))
				if err != nil || !strings.Contains(string(raw), tc.reason) || strings.Contains(string(raw), private) {
					t.Errorf("%s: %q, %v", name, raw, err)
				}
			}
		})
	}
}

func TestCLILoadLogPrivacy(t *testing.T) {
	const private = "fixture123"
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfg, []byte("intercept: {tcp_port: "+private+"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"-dry-run", "-key", "-url"} {
		t.Run(action, func(t *testing.T) {
			stdout, stderr, code := runKeenproxy(t, "-config", cfg, action)
			if code != 1 || stdout != "" || !strings.Contains(stderr, "load configuration: invalid YAML fields or values") || strings.Contains(stderr, private) {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
		})
	}
	stdout, stderr, code := runKeenproxy(t, "-config", cfg, "-dry-run", "-show-sensitive")
	if code != 1 || stdout != "" || !strings.Contains(stderr, private) {
		t.Fatalf("explicit disclosure: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}
