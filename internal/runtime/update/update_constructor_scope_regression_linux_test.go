//go:build linux

package update

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUpdateConstructorExecutableFileOrdinaryRejections(t *testing.T) {
	dir := t.TempDir()
	t.Run("missing", func(t *testing.T) {
		require.False(t, executableFile(filepath.Join(dir, "absent")), "accepted a missing executable")
	})
	t.Run("directory", func(t *testing.T) {
		require.False(t, executableFile(dir), "accepted a directory as an executable file")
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
			require.Equal(t, tt.want, migrationController(path, marker), "migrationController")
		})
	}
}

func TestUpdateConstructorEntwareArchitectureGate(t *testing.T) {
	t.Run("mapped_arm", func(t *testing.T) {
		root, exe, config := entwareTree(t)
		got := newEntware(root, exe, config, "arm", slog.Default())
		require.NotNil(t, got, "rejected a managed Entware installation on a supported architecture")
		require.Equal(t, "armv5", got.arch)
		require.Equal(t, filepath.Join(root, "share/keenproxy/release"), got.metadata)
		require.Equal(t, filepath.Join(root, "bin/sh"), got.shell)
	})
	t.Run("state_blocked", func(t *testing.T) {
		root, exe, config := entwareTree(t)
		// A regular ancestor blocks mkdir without relying on permissions.
		writeTreeFile(t, filepath.Join(root, "var"), "", 0600)
		var output bytes.Buffer
		log := slog.New(slog.NewJSONHandler(&output, nil))
		require.Nil(t, newEntware(root, exe, config, "arm", log), "exposed an Entware updater without a usable state directory")

		// The early architecture and managed-path gates do not log this warning.
		var warning struct {
			Level string `json:"level"`
			Msg   string `json:"msg"`
			Err   string `json:"err"`
		}
		require.NoError(t, json.Unmarshal(output.Bytes(), &warning), "expected a state preparation warning, got %q", output.String())
		require.Equal(t, slog.LevelWarn.String(), warning.Level, "state preparation warning: %+v", warning)
		require.Equal(t, "could not prepare update state", warning.Msg, "state preparation warning: %+v", warning)
		require.NotEmpty(t, warning.Err, "state preparation warning: %+v", warning)
	})
	t.Run("unknown_arch", func(t *testing.T) {
		root, exe, config := entwareTree(t)
		require.Nil(t, newEntware(root, exe, config, "riscv64", slog.Default()), "exposed an Entware updater on an unsupported architecture")
		_, err := os.Stat(filepath.Join(root, "var/lib/keenproxy/updates"))
		require.ErrorIs(t, err, os.ErrNotExist, "unsupported architecture did not leave update state absent")
	})
}
