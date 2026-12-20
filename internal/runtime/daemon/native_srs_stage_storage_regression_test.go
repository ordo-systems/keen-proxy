package daemon

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNativeSRSStageStorage(t *testing.T) {
	data := nativeSRSFixture(t, "first.example", "second.example")
	digest := fmt.Sprintf("%x", sha256.Sum256(data))

	t.Run("publish_and_retain", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "staged")
		d := &Daemon{geoRuntime: geoRuntime{nativeSRSDir: root}}
		path := filepath.Join(root, digest+".srs")
		stage := func() os.FileInfo {
			t.Helper()
			got, err := d.StageNativeSRS(t.Context(), data)
			require.NoError(t, err, "stage native SRS")
			require.Equal(t, digest, got, "stage digest")
			file, err := d.OpenNativeSRS(got)
			require.NoError(t, err)
			defer file.Close()
			raw, err := io.ReadAll(file)
			require.NoError(t, err, "backup read")
			require.Equal(t, data, raw, "backup returned unexpected bytes")
			info, err := file.Stat()
			require.NoError(t, err)
			mode := info.Mode().Perm()
			assert.Zero(t, mode&^0o600, "staged mode = %v; want mode no broader than 0600", mode)
			assert.Equal(t, 2, d.nativeSRSRuleCounts[digest], "staged rule count")
			return info
		}
		first := stage()
		info, err := os.Stat(root)
		require.NoError(t, err)
		mode := info.Mode().Perm()
		assert.Zero(t, mode&^0o700, "storage mode = %v; want mode no broader than 0700", mode)
		old := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
		require.NoError(t, os.Chtimes(path, old, old))
		// Simulate staging the same content after an in-memory cache eviction.
		delete(d.nativeSRSRuleCounts, digest)
		again := stage()
		assert.True(t, os.SameFile(first, again), "duplicate upload must extend retention without replacing the file: mtime=%v", again.ModTime())
		assert.True(t, again.ModTime().After(old), "duplicate upload must extend retention without replacing the file: mtime=%v", again.ModTime())
	})

	t.Run("validation_and_admission", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "unused")
		d := &Daemon{geoRuntime: geoRuntime{nativeSRSDir: root}, closed: true}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		var validation NativeSRSDiagnostic
		got, err := d.StageNativeSRS(ctx, []byte("not SRS"))
		assert.Empty(t, got, "invalid bytes must yield a validation diagnostic before cancellation")
		if assert.ErrorAs(t, err, &validation, "invalid bytes must yield a validation diagnostic before cancellation") {
			assert.Contains(t, validation.Error(), "SRS", "invalid bytes must yield a validation diagnostic before cancellation")
		}
		got, err = d.StageNativeSRS(ctx, data)
		assert.Empty(t, got, "canceled valid upload must return its context error")
		assert.ErrorIs(t, err, context.Canceled, "canceled valid upload must return its context error")
		got, err = d.StageNativeSRS(t.Context(), data)
		assert.Empty(t, got, "stopped daemon must reject valid upload")
		assert.ErrorIs(t, err, errDaemonStopping, "stopped daemon must reject valid upload")
		_, err = os.Stat(root)
		assert.ErrorIs(t, err, os.ErrNotExist, "rejection left staged state")
		assert.Empty(t, d.nativeSRSRuleCounts, "rejection left staged state")
	})

	t.Run("storage_errors", func(t *testing.T) {
		dir := t.TempDir()
		barrier := filepath.Join(dir, "file")
		require.NoError(t, os.WriteFile(barrier, nil, 0o600))
		d := &Daemon{geoRuntime: geoRuntime{nativeSRSDir: filepath.Join(barrier, "srs")}}
		expectError := func(want string) {
			t.Helper()
			got, err := d.StageNativeSRS(t.Context(), data)
			assert.Empty(t, got, "stage digest")
			assert.EqualError(t, err, want, "stage error")
			assert.Empty(t, d.nativeSRSRuleCounts, "failed stage cached a rule count")
		}
		expectError("cannot create native SRS storage")
		d.nativeSRSDir = dir
		require.NoError(t, os.Truncate(barrier, 64<<20)) // sparse fixture, over quota with any nonempty upload
		expectError("native SRS storage limit exceeded")
		require.NoError(t, os.Truncate(barrier, 0))
		path := filepath.Join(dir, digest+".srs")
		require.NoError(t, os.Mkdir(path, 0o700))
		expectError("cannot store native SRS file")
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		if assert.Len(t, entries, 2, "failed publication left staging files or changed the destination: %v", entries) {
			assert.Equal(t, filepath.Base(path), entries[0].Name(), "failed publication changed the destination")
			assert.True(t, entries[0].IsDir(), "failed publication changed the destination")
			assert.Equal(t, "file", entries[1].Name(), "failed publication left staging files")
		}
	})
}
