package kmods

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAutoloadMarkerLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	require.NoError(t, os.Mkdir(dir, 0o700))
	cfg := filepath.Join(dir, "config.yaml")

	require.ErrorIs(t, SetAutoload(cfg, "unknown", true), ErrModuleNotLoadable, "unknown feature")
	require.ErrorIs(t, SetAutoload("", "guard", true), ErrModuleNotLoadable, "empty configPath")

	require.NoError(t, SetAutoload(cfg, "guard", true), "enable guard")
	before, err := os.Lstat(cfg + ".autoload-guard")
	require.NoError(t, err, "marker after enable")
	require.True(t, before.Mode().IsRegular(), "marker after enable should be regular file")
	require.Zero(t, before.Size(), "marker after enable should be empty")
	// Idempotent re-enable preserves the existing marker inode.
	require.NoError(t, SetAutoload(cfg, "guard", true), "re-enable guard")
	after, err := os.Lstat(cfg + ".autoload-guard")
	require.NoError(t, err, "marker after re-enable")
	require.True(t, os.SameFile(before, after), "re-enable replaced marker")

	status := KernelModuleStatus{State: "registered", CanAutoload: true}
	DecorateAutoload(cfg, "guard", &status)
	require.True(t, status.Autoload, "decorated status = %+v", status)
	require.True(t, status.CanAutoload, "decorated status = %+v", status)

	var loaded string
	enrolled, verified, err := LoadSaved(t.Context(), cfg, "guard", func(_ context.Context, feature string) (bool, error) {
		loaded = feature
		return true, nil
	})
	require.NoError(t, err)
	require.True(t, enrolled)
	require.True(t, verified)
	require.Equal(t, "guard", loaded)

	require.NoError(t, SetAutoload(cfg, "guard", false), "disable guard")
	_, err = os.Lstat(cfg + ".autoload-guard")
	require.ErrorIs(t, err, os.ErrNotExist, "marker remained after disable")
	enrolled, verified, err = LoadSaved(t.Context(), cfg, "guard", func(context.Context, string) (bool, error) {
		require.FailNow(t, "loader invoked without marker")
		return false, nil
	})
	require.NoError(t, err)
	require.False(t, enrolled)
	require.False(t, verified)
}

func TestAutoloadMarkerRejectsUnsafeFixtures(t *testing.T) {
	for _, kind := range []string{"symlink", "directory", "hardlink", "writable_marker", "writable_dir", "nonempty"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			require.NoError(t, os.Mkdir(dir, 0o700))
			cfg := filepath.Join(dir, "config.yaml")
			marker := cfg + ".autoload-guard"
			target := filepath.Join(dir, "target")
			require.NoError(t, os.WriteFile(target, nil, 0o600))
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink(target, marker)
			case "directory":
				err = os.Mkdir(marker, 0o700)
			case "hardlink":
				err = os.Link(target, marker)
			case "writable_marker":
				err = os.WriteFile(marker, nil, 0o600)
				if err == nil {
					err = os.Chmod(marker, 0o622)
				}
			case "writable_dir":
				err = os.WriteFile(marker, nil, 0o600)
				if err == nil {
					err = os.Chmod(dir, 0o722)
				}
			case "nonempty":
				err = os.WriteFile(marker, []byte("x"), 0o600)
			}
			require.NoError(t, err)
			enrolled, verified, err := LoadSaved(t.Context(), cfg, "guard", nil)
			require.Error(t, err, "LoadSaved accepted %s", kind)
			require.False(t, enrolled, "LoadSaved accepted %s", kind)
			require.False(t, verified, "LoadSaved accepted %s", kind)
			status := KernelModuleStatus{State: "registered", CanAutoload: true}
			DecorateAutoload(cfg, "guard", &status)
			require.False(t, status.Autoload, "DecorateAutoload accepted %s: %+v", kind, status)
			require.False(t, status.CanAutoload, "DecorateAutoload accepted %s: %+v", kind, status)
		})
	}
}
