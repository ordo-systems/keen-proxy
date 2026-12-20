package daemon

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNativeSRSCollectRetention(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "synthetic.yaml")
	digest := func(token string) string { return strings.Repeat(token, 64) }
	cfg := func(token string) *model.Config {
		c := &model.Config{NativeRuleSets: []model.NativeRuleSet{{
			ID: "synthetic", Name: "Synthetic", Digest: digest(token),
		}}}
		c.Defaults()
		return c
	}
	mustNativeSRSCollectFixture(t, configstore.Save(path, cfg("a")))
	mustNativeSRSCollectFixture(t, configstore.Save(path, cfg("b")))
	d := &Daemon{
		cfg: cfg("c"),
		apply: applyRuntime{
			unsaved:         cfg("d"),
			rollbackPending: cfg("e"),
		},
		geoRuntime: geoRuntime{nativeSRSState: map[string]NativeSRSStatus{"synthetic": {PendingDigest: digest("f")}}},
	}
	d.opt.ConfigPath = path
	now := time.Now()
	old, fresh := now.Add(-25*time.Hour), now.Add(-23*time.Hour)
	for _, file := range []struct {
		name string
		size int
		when time.Time
	}{
		{digest("a") + ".srs", 1, old}, // Saved previous.
		{digest("b") + ".srs", 2, old}, // Saved current, distinct from live.
		{digest("c") + ".srs", 3, old}, // Live.
		{digest("d") + ".srs", 4, old}, // Unsaved.
		{digest("e") + ".srs", 5, old}, // Pending rollback.
		{digest("f") + ".srs", 6, old}, // Pending activation.
		{digest("0") + ".srs", 7, old}, // Expired unreferenced blob.
		{digest("1") + ".srs", 8, fresh},
		{digest("2") + ".srs", 9, old}, // The replacement is neither counted nor removed.
		{".stage-stale", 10, old},
		{".stage-fresh", 11, fresh},
		{strings.Repeat("AB", 32) + ".srs", 12, old}, // Not a valid stored digest.
		{digest("3") + ".srs.bak", 13, old},
		{".stage", 14, old}, // Not owned staging.
	} {
		writeNativeSRSCollectFixture(t, dir, file.name, make([]byte, file.size), file.when)
	}
	target := filepath.Join(t.TempDir(), "synthetic-target")
	writeNativeSRSCollectFixture(t, filepath.Dir(target), filepath.Base(target), []byte("target data"), old)
	mustNativeSRSCollectFixture(t, os.Symlink(target, filepath.Join(dir, ".stage-link")))
	mustNativeSRSCollectFixture(t, os.Mkdir(filepath.Join(dir, ".stage-directory"), 0o700))
	writeNativeSRSCollectFixture(t, filepath.Join(dir, ".stage-directory"), "child", []byte("nested data"), old)

	used, err := d.collectNativeSRSLocked(dir, digest("2"))
	assert.Equal(t, int64(79), used, "used bytes")
	assert.NoError(t, err, "collect native SRS")
	want := []string{
		".stage", ".stage-directory", ".stage-fresh", ".stage-link",
		digest("1") + ".srs", digest("2") + ".srs", digest("3") + ".srs.bak", strings.Repeat("AB", 32) + ".srs",
		digest("a") + ".srs", digest("b") + ".srs", digest("c") + ".srs",
		digest("d") + ".srs", digest("e") + ".srs", digest("f") + ".srs",
	}
	entries, err := os.ReadDir(dir)
	mustNativeSRSCollectFixture(t, err)
	got := make([]string, 0, len(entries))
	for _, entry := range entries {
		got = append(got, entry.Name())
	}
	assert.Equal(t, want, got, "remaining entries")
	for _, file := range []struct{ path, want string }{
		{target, "target data"}, {filepath.Join(dir, ".stage-directory", "child"), "nested data"},
	} {
		got, err := os.ReadFile(file.path)
		assert.NoError(t, err, "%s read", file.path)
		assert.Equal(t, file.want, string(got), "%s contents", file.path)
	}
}

func TestNativeSRSCollectHistory(t *testing.T) {
	for _, tt := range []struct {
		name         string
		root         string
		previous     string
		wantRetained bool
	}{
		{name: "no configured history"},
		{name: "missing configuration"},
		{name: "no predecessor", root: "schema_version: 1\n"},
		{name: "unreadable current", root: "unrecognized: true\n", previous: "schema_version: 1\n", wantRetained: true},
		{name: "unreadable predecessor", root: "schema_version: 1\n", previous: "[", wantRetained: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			d := &Daemon{}
			if tt.name != "no configured history" {
				d.opt.ConfigPath = filepath.Join(dir, "synthetic.yaml")
				if tt.root != "" {
					mustNativeSRSCollectFixture(t, os.WriteFile(d.opt.ConfigPath, []byte(tt.root), 0o600))
				}
				if tt.previous != "" {
					mustNativeSRSCollectFixture(t, os.WriteFile(d.opt.ConfigPath+".previous", []byte(tt.previous), 0o600))
				}
			}
			blobs := t.TempDir()
			name := ".stage-old"
			writeNativeSRSCollectFixture(t, blobs, name, []byte("old"), time.Now().Add(-25*time.Hour))
			used, err := d.collectNativeSRSLocked(blobs, "")
			got, readErr := os.ReadFile(filepath.Join(blobs, name))
			if tt.wantRetained {
				assert.Equal(t, int64(3), used, "unknown history used bytes")
				assert.NoError(t, err, "unknown history collect error")
				assert.NoError(t, readErr, "unknown history read error")
				assert.Equal(t, "old", string(got), "unknown history contents")
			} else {
				assert.Zero(t, used, "absent history used bytes")
				assert.NoError(t, err, "absent history collect error")
				assert.ErrorIs(t, readErr, os.ErrNotExist, "absent history read error")
			}
		})
	}
}

func TestNativeSRSCollectErrors(t *testing.T) {
	check := func(t *testing.T, dir, replacing string, wantErr error, wantOp, wantName string) {
		t.Helper()
		used, err := (&Daemon{}).collectNativeSRSLocked(dir, replacing)
		var pathErr *os.PathError
		assert.Zero(t, used, "collect bytes")
		assert.ErrorIs(t, err, wantErr, "collect error")
		if assert.ErrorAs(t, err, &pathErr, "collect path error") {
			assert.Equal(t, wantOp, pathErr.Op, "collect path error op")
			assert.Equal(t, wantName, filepath.Base(pathErr.Path), "collect path error name")
		}
	}
	t.Run("read directory", func(t *testing.T) {
		check(t, filepath.Join(t.TempDir(), "missing"), "", os.ErrNotExist, "open", "missing")
	})
	t.Run("replacement is skipped before stat", func(t *testing.T) {
		dir := t.TempDir()
		now := time.Now()
		writeNativeSRSCollectFixture(t, dir, "a.srs", []byte("replacement"), now)
		writeNativeSRSCollectFixture(t, dir, "z", []byte("inaccessible"), now)
		mustNativeSRSCollectFixture(t, os.Chmod(dir, 0o400))
		t.Cleanup(func() { mustNativeSRSCollectFixture(t, os.Chmod(dir, 0o700)) })
		// ReadDir can stat entries eagerly when the filesystem does not supply their types.
		entries, err := os.ReadDir(dir)
		if errors.Is(err, os.ErrPermission) {
			t.Skipf("fixture cannot enumerate entries without search permission: %v", err)
		}
		mustNativeSRSCollectFixture(t, err)
		require.Len(t, entries, 2, "fixture entries = %v; want a.srs and z", entries)
		require.Equal(t, "a.srs", entries[0].Name(), "fixture entries = %v", entries)
		require.Equal(t, "z", entries[1].Name(), "fixture entries = %v", entries)
		metadataReadable := false
		for _, entry := range entries {
			if _, err := entry.Info(); err == nil {
				metadataReadable = true
			} else {
				require.ErrorIs(t, err, os.ErrPermission, "fixture stat %s", entry.Name())
			}
		}
		if metadataReadable {
			t.Skip("fixture does not deny stat on both entries")
		}
		check(t, dir, "a", os.ErrPermission, "lstat", "z")
	})
	t.Run("first removal error wins in name order", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("requires directory permissions to deny removal")
		}
		dir := t.TempDir()
		old := time.Now().Add(-25 * time.Hour)
		writeNativeSRSCollectFixture(t, dir, ".stage-z", []byte("second"), old)
		writeNativeSRSCollectFixture(t, dir, ".stage-a", []byte("first"), old)
		writeNativeSRSCollectFixture(t, dir, ".stage-0", []byte("fresh bytes"), time.Now())
		mustNativeSRSCollectFixture(t, os.Chmod(dir, 0o500))
		t.Cleanup(func() { mustNativeSRSCollectFixture(t, os.Chmod(dir, 0o700)) })
		check(t, dir, "", os.ErrPermission, "remove", ".stage-a")
	})
}

func TestNativeSRSStageReplacesWithinQuota(t *testing.T) {
	dir := t.TempDir()
	d := &Daemon{geoRuntime: geoRuntime{nativeSRSDir: dir}}
	data := nativeSRSFixture(t, "synthetic.example")
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	name := digest + ".srs"
	garbage := []byte("corrupt local blob")
	old := time.Now().Add(-25 * time.Hour)
	writeNativeSRSCollectFixture(t, dir, name, garbage, old)
	filler := filepath.Join(dir, "foreign-bytes")
	writeNativeSRSCollectFixture(t, dir, "foreign-bytes", nil, old)
	available := int64((64 << 20) - len(data))
	mustNativeSRSCollectFixture(t, os.Truncate(filler, available))
	got, err := d.StageNativeSRS(t.Context(), data)
	require.NoError(t, err, "replace at exact quota")
	require.Equal(t, digest, got, "replace at exact quota")
	raw, err := os.ReadFile(filepath.Join(dir, name))
	require.NoError(t, err, "replacement not published")
	require.Equal(t, data, raw, "replacement not published")

	writeNativeSRSCollectFixture(t, dir, name, garbage, old)
	mustNativeSRSCollectFixture(t, os.Truncate(filler, available+1))
	got, err = d.StageNativeSRS(t.Context(), data)
	assert.Empty(t, got, "replace one byte over quota")
	assert.ErrorContains(t, err, "storage limit", "replace one byte over quota")
	raw, err = os.ReadFile(filepath.Join(dir, name))
	assert.NoError(t, err, "rejected replacement read")
	assert.Equal(t, garbage, raw, "rejected replacement changed existing bytes")
}

func writeNativeSRSCollectFixture(t *testing.T, dir, name string, data []byte, when time.Time) {
	t.Helper()
	path := filepath.Join(dir, name)
	mustNativeSRSCollectFixture(t, os.WriteFile(path, data, 0o600))
	mustNativeSRSCollectFixture(t, os.Chtimes(path, when, when))
}

func mustNativeSRSCollectFixture(t *testing.T, err error) {
	t.Helper()
	require.NoError(t, err)
}
