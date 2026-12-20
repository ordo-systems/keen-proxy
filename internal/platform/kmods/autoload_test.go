package kmods

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAutoloadMarkerLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "config.yaml")

	if err := SetAutoload(cfg, "unknown", true); !errors.Is(err, ErrModuleNotLoadable) {
		t.Fatalf("unknown feature = %v, want ErrModuleNotLoadable", err)
	}
	if err := SetAutoload("", "guard", true); !errors.Is(err, ErrModuleNotLoadable) {
		t.Fatalf("empty configPath = %v, want ErrModuleNotLoadable", err)
	}

	if err := SetAutoload(cfg, "guard", true); err != nil {
		t.Fatalf("enable guard: %v", err)
	}
	before, err := os.Lstat(cfg + ".autoload-guard")
	if err != nil || !before.Mode().IsRegular() || before.Size() != 0 {
		t.Fatalf("marker after enable = (%v, %v)", before, err)
	}
	// Idempotent re-enable preserves the existing marker inode.
	if err := SetAutoload(cfg, "guard", true); err != nil {
		t.Fatalf("re-enable guard: %v", err)
	}
	if after, err := os.Lstat(cfg + ".autoload-guard"); err != nil || !os.SameFile(before, after) {
		t.Fatalf("re-enable replaced marker: %v, %v", after, err)
	}

	status := KernelModuleStatus{State: "registered", CanAutoload: true}
	DecorateAutoload(cfg, "guard", &status)
	if !status.Autoload || !status.CanAutoload {
		t.Fatalf("decorated status = %+v, want Autoload=true CanAutoload=true", status)
	}

	var loaded string
	enrolled, verified, err := LoadSaved(t.Context(), cfg, "guard", func(_ context.Context, feature string) (bool, error) {
		loaded = feature
		return true, nil
	})
	if err != nil || !enrolled || !verified || loaded != "guard" {
		t.Fatalf("LoadSaved = (%t, %t, %v, loaded=%q), want (true, true, nil, guard)", enrolled, verified, err, loaded)
	}

	if err := SetAutoload(cfg, "guard", false); err != nil {
		t.Fatalf("disable guard: %v", err)
	}
	if _, err := os.Lstat(cfg + ".autoload-guard"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("marker remained after disable: %v", err)
	}
	enrolled, verified, err = LoadSaved(t.Context(), cfg, "guard", func(context.Context, string) (bool, error) {
		t.Fatal("loader invoked without marker")
		return false, nil
	})
	if err != nil || enrolled || verified {
		t.Fatalf("LoadSaved without marker = (%t, %t, %v), want (false, false, nil)", enrolled, verified, err)
	}
}

func TestAutoloadMarkerRejectsUnsafeFixtures(t *testing.T) {
	for _, kind := range []string{"symlink", "directory", "hardlink", "writable_marker", "writable_dir", "nonempty"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			cfg := filepath.Join(dir, "config.yaml")
			marker := cfg + ".autoload-guard"
			target := filepath.Join(dir, "target")
			if err := os.WriteFile(target, nil, 0o600); err != nil {
				t.Fatal(err)
			}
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
			if err != nil {
				t.Fatal(err)
			}
			if enrolled, verified, err := LoadSaved(t.Context(), cfg, "guard", nil); enrolled || verified || err == nil {
				t.Fatalf("LoadSaved accepted %s: enrolled=%t verified=%t err=%v", kind, enrolled, verified, err)
			}
			status := KernelModuleStatus{State: "registered", CanAutoload: true}
			DecorateAutoload(cfg, "guard", &status)
			if status.Autoload || status.CanAutoload {
				t.Fatalf("DecorateAutoload accepted %s: %+v", kind, status)
			}
		})
	}
}
