package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
			if err != nil || got != digest {
				t.Fatalf("stage returned %q, %v; want digest %q", got, err, digest)
			}
			file, err := d.OpenNativeSRS(got)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			raw, err := io.ReadAll(file)
			if err != nil || !bytes.Equal(raw, data) {
				t.Fatalf("backup returned %x, %v; want original bytes", raw, err)
			}
			info, err := file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			if mode := info.Mode().Perm(); mode&^0o600 != 0 || d.nativeSRSRuleCounts[digest] != 2 {
				t.Errorf("staged mode = %v, rule count = %d; want mode no broader than 0600 and rule count 2", mode, d.nativeSRSRuleCounts[digest])
			}
			return info
		}
		first := stage()
		if info, err := os.Stat(root); err != nil {
			t.Fatal(err)
		} else if mode := info.Mode().Perm(); mode&^0o700 != 0 {
			t.Errorf("storage mode = %v; want mode no broader than 0700", mode)
		}
		old := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
		// Simulate staging the same content after an in-memory cache eviction.
		delete(d.nativeSRSRuleCounts, digest)
		again := stage()
		if !os.SameFile(first, again) || !again.ModTime().After(old) {
			t.Errorf("duplicate upload must extend retention without replacing the file: mtime=%v", again.ModTime())
		}
	})

	t.Run("validation_and_admission", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "unused")
		d := &Daemon{geoRuntime: geoRuntime{nativeSRSDir: root}, closed: true}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		var validation NativeSRSDiagnostic
		if got, err := d.StageNativeSRS(ctx, []byte("not SRS")); got != "" || !errors.As(err, &validation) || !strings.Contains(validation.Error(), "SRS") {
			t.Errorf("invalid bytes must yield a validation diagnostic before cancellation; got %q, %v", got, err)
		}
		if got, err := d.StageNativeSRS(ctx, data); got != "" || !errors.Is(err, context.Canceled) {
			t.Errorf("canceled valid upload must return its context error; got %q, %v", got, err)
		}
		if got, err := d.StageNativeSRS(t.Context(), data); got != "" || !errors.Is(err, errDaemonStopping) {
			t.Errorf("stopped daemon must reject valid upload; got %q, %v", got, err)
		}
		if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) || len(d.nativeSRSRuleCounts) != 0 {
			t.Errorf("rejection left staged state: stat=%v counts=%v", err, d.nativeSRSRuleCounts)
		}
	})

	t.Run("storage_errors", func(t *testing.T) {
		dir := t.TempDir()
		barrier := filepath.Join(dir, "file")
		if err := os.WriteFile(barrier, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		d := &Daemon{geoRuntime: geoRuntime{nativeSRSDir: filepath.Join(barrier, "srs")}}
		expectError := func(want string) {
			t.Helper()
			got, err := d.StageNativeSRS(t.Context(), data)
			if got != "" || err == nil || err.Error() != want {
				t.Errorf("stage returned %q, %v; want empty digest and %q", got, err, want)
			}
			if len(d.nativeSRSRuleCounts) != 0 {
				t.Errorf("failed stage cached a rule count: %v", d.nativeSRSRuleCounts)
			}
		}
		expectError("cannot create native SRS storage")
		d.nativeSRSDir = dir
		if err := os.Truncate(barrier, 64<<20); err != nil { // sparse fixture, over quota with any nonempty upload
			t.Fatal(err)
		}
		expectError("native SRS storage limit exceeded")
		if err := os.Truncate(barrier, 0); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, digest+".srs")
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		expectError("cannot store native SRS file")
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 2 || entries[0].Name() != filepath.Base(path) || !entries[0].IsDir() || entries[1].Name() != "file" {
			t.Errorf("failed publication left staging files or changed the destination: %v", entries)
		}
	})
}
