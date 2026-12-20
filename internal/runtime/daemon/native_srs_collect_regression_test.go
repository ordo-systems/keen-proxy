package daemon

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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
		applyRuntime: applyRuntime{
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
	if used != 79 || err != nil {
		t.Errorf("used bytes = %d, err = %v; want 79, nil", used, err)
	}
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
	if !slices.Equal(got, want) {
		t.Errorf("remaining entries = %q; want %q", got, want)
	}
	for _, file := range []struct{ path, want string }{
		{target, "target data"}, {filepath.Join(dir, ".stage-directory", "child"), "nested data"},
	} {
		if got, err := os.ReadFile(file.path); string(got) != file.want || err != nil {
			t.Errorf("%s contents = %q, err = %v; want %q", file.path, got, err, file.want)
		}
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
				if used != 3 || err != nil || readErr != nil || string(got) != "old" {
					t.Errorf("unknown history: used=%d err=%v contents=%q readErr=%v", used, err, got, readErr)
				}
			} else if used != 0 || err != nil || !errors.Is(readErr, os.ErrNotExist) {
				t.Errorf("absent history: used=%d err=%v readErr=%v", used, err, readErr)
			}
		})
	}
}

func TestNativeSRSCollectErrors(t *testing.T) {
	check := func(t *testing.T, dir, replacing string, wantErr error, wantOp, wantName string) {
		t.Helper()
		used, err := (&Daemon{}).collectNativeSRSLocked(dir, replacing)
		var pathErr *os.PathError
		if used != 0 || !errors.Is(err, wantErr) || !errors.As(err, &pathErr) ||
			pathErr.Op != wantOp || filepath.Base(pathErr.Path) != wantName {
			t.Errorf("collect = %d, %v; want zero bytes and %s error for %s: %v", used, err, wantOp, wantName, wantErr)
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
		if len(entries) != 2 || entries[0].Name() != "a.srs" || entries[1].Name() != "z" {
			t.Fatalf("fixture entries = %v; want a.srs and z", entries)
		}
		metadataReadable := false
		for _, entry := range entries {
			if _, err := entry.Info(); err == nil {
				metadataReadable = true
			} else if !errors.Is(err, os.ErrPermission) {
				t.Fatalf("fixture stat %s: %v", entry.Name(), err)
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
	if got, err := d.StageNativeSRS(t.Context(), data); got != digest || err != nil {
		t.Fatalf("replace at exact quota: digest=%q err=%v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, name)); !bytes.Equal(got, data) || err != nil {
		t.Fatalf("replacement not published: bytes=%x err=%v", got, err)
	}

	writeNativeSRSCollectFixture(t, dir, name, garbage, old)
	mustNativeSRSCollectFixture(t, os.Truncate(filler, available+1))
	if got, err := d.StageNativeSRS(t.Context(), data); got != "" || err == nil || !strings.Contains(err.Error(), "storage limit") {
		t.Errorf("replace one byte over quota: digest=%q err=%v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, name)); !bytes.Equal(got, garbage) || err != nil {
		t.Errorf("rejected replacement changed existing bytes: bytes=%q err=%v", got, err)
	}
}

func writeNativeSRSCollectFixture(t *testing.T, dir, name string, data []byte, when time.Time) {
	t.Helper()
	path := filepath.Join(dir, name)
	mustNativeSRSCollectFixture(t, os.WriteFile(path, data, 0o600))
	mustNativeSRSCollectFixture(t, os.Chtimes(path, when, when))
}

func mustNativeSRSCollectFixture(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
