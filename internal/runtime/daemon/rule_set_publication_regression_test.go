package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRuleSetPublicationDiagnosticsRegression(t *testing.T) {
	const name = "rules.json"
	checkPathError := func(t *testing.T, err error, op, path string) {
		t.Helper()
		var failure *os.PathError
		require.ErrorAs(t, err, &failure, "want %q PathError for %q with a cause", op, path)
		require.Equal(t, op, failure.Op)
		require.Equal(t, path, failure.Path)
		require.NotNil(t, failure.Err)
	}

	t.Run("invalid-name-precedes-directory-open", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "missing")
		for _, invalid := range []string{"", ".", "..", "nested/rules.json", `nested\rules.json`, "nul\x00.json"} {
			err := writeFile(dir, invalid, []byte("rules"), 0o600)
			assert.ErrorIs(t, err, os.ErrInvalid, "name %q did not fail before directory open", invalid)
			assert.ErrorContains(t, err, "not a child filename", "name %q did not fail before directory open", invalid)
		}
		checkPathError(t, writeFile(dir, name, []byte("rules"), 0o600), "open rule-set directory", dir)
	})
	t.Run("identical-and-same-size-updates", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, name)
		reference := filepath.Join(dir, "private-mode-reference")
		require.NoError(t, os.WriteFile(reference, nil, 0o600))
		wantMode, err := os.Stat(reference)
		require.NoError(t, err)
		first := strings.Repeat("x", 4096) + "old"
		second := strings.Repeat("x", 4096) + "new"
		publish := func(data string) {
			t.Helper()
			require.NoError(t, writeFile(dir, name, []byte(data), 0o600), "publish rule set")
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, data, string(got))
		}
		publish(first)
		stamp := time.Unix(1_600_000_000, 0)
		require.NoError(t, os.Chtimes(path, stamp, stamp))
		before, err := os.Stat(path)
		require.NoError(t, err)
		publish(first)
		got, err := os.Stat(path)
		require.NoError(t, err)
		require.True(t, os.SameFile(before, got), "identical publication touched the watched file")
		require.True(t, got.ModTime().Equal(before.ModTime()), "identical publication changed mtime")
		publish(second)
		got, err = os.Stat(path)
		require.NoError(t, err)
		require.False(t, os.SameFile(before, got), "same-size update did not replace the watched file")
		require.Equal(t, wantMode.Mode().Perm(), got.Mode().Perm(), "replacement permissions")
		publish("")
	})
	t.Run("destination-symlink-does-not-own-target", func(t *testing.T) {
		dir := t.TempDir()
		const target = "fixture.json"
		payload := []byte("same bytes")
		targetPath, path := filepath.Join(dir, target), filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(targetPath, payload, 0o600))
		info, err := os.Stat(targetPath)
		require.NoError(t, err)
		require.NoError(t, os.Symlink(target, path))
		require.NoError(t, writeFile(dir, name, payload, 0o600))
		got, err := os.Lstat(path)
		require.NoError(t, err)
		require.True(t, got.Mode().IsRegular(), "destination was not independently published as a regular file")
		require.False(t, os.SameFile(info, got), "destination still points to target file")
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, "same bytes", string(raw))
		got, err = os.Stat(targetPath)
		require.NoError(t, err)
		require.True(t, os.SameFile(info, got), "publication changed the independently owned file")
		require.True(t, got.ModTime().Equal(info.ModTime()), "publication changed target mtime")
		raw, err = os.ReadFile(targetPath)
		require.NoError(t, err)
		require.Equal(t, "same bytes", string(raw))
	})
	t.Run("failed-publish-cleans-only-its-temp-file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, name)
		require.NoError(t, os.Mkdir(path, 0o700))
		const sibling = ".rule-set-unrelated"
		require.NoError(t, os.WriteFile(filepath.Join(dir, sibling), []byte("keep me"), 0o600))
		for range 2 {
			checkPathError(t, writeFile(dir, name, []byte("rules"), 0o600), "publish rule set", path)
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			require.Len(t, entries, 2, "failed publication left staging or removed another entry")
			require.Equal(t, sibling, entries[0].Name())
			require.Equal(t, name, entries[1].Name())
			require.True(t, entries[1].IsDir())
			got, err := os.ReadFile(filepath.Join(dir, sibling))
			require.NoError(t, err)
			require.Equal(t, "keep me", string(got), "failed publication changed unrelated contents")
		}
	})
}
