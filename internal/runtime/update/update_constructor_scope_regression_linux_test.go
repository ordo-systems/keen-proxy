//go:build linux

package update

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

func TestUpdateConstructorExecutableFileOrdinaryRejections(t *testing.T) {
	dir := t.TempDir()
	t.Run("missing", func(t *testing.T) {
		if executableFile(filepath.Join(dir, "absent")) {
			t.Fatal("accepted a missing executable")
		}
	})
	t.Run("directory", func(t *testing.T) {
		if executableFile(dir) {
			t.Fatal("accepted a directory as an executable file")
		}
	})
}

func TestUpdateConstructorMigrationControllerRequiresBothMarkers(t *testing.T) {
	const marker = "# KeenProxy Entware service"
	const lock = "# KEENPROXY_SERVICE_LOCK_TOKEN"
	for _, tt := range []struct {
		name string
		body string
		want bool
	}{
		{"marker_only", marker + "\n", false},
		{"token_only", lock + "\n", false},
		{"both", marker + "\n" + lock + "\n", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, _, _ := entwareTree(t)
			path := filepath.Join(root, "etc/init.d/S99keenproxy")
			// Replace only the contents of the existing inert fixture.
			writeTreeFile(t, path, tt.body, 0)
			if got := migrationController(path, marker); got != tt.want {
				t.Fatalf("migrationController = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestUpdateConstructorEntwareArchitectureGate(t *testing.T) {
	t.Run("mapped_arm", func(t *testing.T) {
		root, exe, config := entwareTree(t)
		got := newEntware(root, exe, config, "arm", slog.Default())
		if got == nil {
			t.Fatal("rejected a managed Entware installation on a supported architecture")
		}
		if got.arch != "armv5" || got.metadata != filepath.Join(root, "share/keenproxy/release") ||
			got.shell != filepath.Join(root, "bin/sh") {
			t.Fatalf("Entware arch, release metadata and shell = %q, %q, %q", got.arch, got.metadata, got.shell)
		}
	})
	t.Run("state_blocked", func(t *testing.T) {
		root, exe, config := entwareTree(t)
		// A regular ancestor blocks mkdir without relying on permissions.
		writeTreeFile(t, filepath.Join(root, "var"), "", 0600)
		var output bytes.Buffer
		log := slog.New(slog.NewJSONHandler(&output, nil))
		if got := newEntware(root, exe, config, "arm", log); got != nil {
			t.Fatal("exposed an Entware updater without a usable state directory")
		}

		// The early architecture and managed-path gates do not log this warning.
		var warning struct {
			Level string `json:"level"`
			Msg   string `json:"msg"`
			Err   string `json:"err"`
		}
		if err := json.Unmarshal(output.Bytes(), &warning); err != nil {
			t.Fatalf("expected a state preparation warning, got %q: %v", output.String(), err)
		}
		if warning.Level != slog.LevelWarn.String() || warning.Msg != "could not prepare update state" ||
			warning.Err == "" {
			t.Fatalf("state preparation warning = %+v, want WARN with a nonempty cause", warning)
		}
	})
	t.Run("unknown_arch", func(t *testing.T) {
		root, exe, config := entwareTree(t)
		if got := newEntware(root, exe, config, "riscv64", slog.Default()); got != nil {
			t.Fatal("exposed an Entware updater on an unsupported architecture")
		}
		if _, err := os.Stat(filepath.Join(root, "var/lib/keenproxy/updates")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unsupported architecture did not leave update state absent: %v", err)
		}
	})
}
