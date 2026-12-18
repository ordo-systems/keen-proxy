package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRuleSetPublicationDiagnosticsRegression(t *testing.T) {
	const name = "rules.json"
	checkPathError := func(t *testing.T, err error, op, path string) {
		t.Helper()
		var failure *os.PathError
		if !errors.As(err, &failure) || failure.Op != op || failure.Path != path || failure.Err == nil {
			t.Fatalf("want %q PathError for %q with a cause, got %#v", op, path, err)
		}
	}

	t.Run("invalid-name-precedes-directory-open", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "missing")
		for _, invalid := range []string{"", ".", "..", "nested/rules.json", `nested\rules.json`, "nul\x00.json"} {
			err := writeFile(dir, invalid, []byte("rules"), 0o600)
			if !errors.Is(err, os.ErrInvalid) || !strings.Contains(err.Error(), "not a child filename") {
				t.Errorf("name %q did not fail before directory open: %v", invalid, err)
			}
		}
		checkPathError(t, writeFile(dir, name, []byte("rules"), 0o600), "open rule-set directory", dir)
	})
	t.Run("identical-and-same-size-updates", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, name)
		reference := filepath.Join(dir, "private-mode-reference")
		if err := os.WriteFile(reference, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		wantMode, err := os.Stat(reference)
		if err != nil {
			t.Fatal(err)
		}
		first := strings.Repeat("x", 4096) + "old"
		second := strings.Repeat("x", 4096) + "new"
		publish := func(data string) {
			t.Helper()
			if err := writeFile(dir, name, []byte(data), 0o600); err != nil {
				t.Fatalf("publish rule set: %v", err)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != data {
				t.Fatalf("published bytes differ: size=%d, err=%v", len(got), err)
			}
		}
		publish(first)
		stamp := time.Unix(1_600_000_000, 0)
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		before, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		publish(first)
		if got, err := os.Stat(path); err != nil || !os.SameFile(before, got) ||
			!got.ModTime().Equal(before.ModTime()) {
			t.Fatalf("identical publication touched the watched file: %v", err)
		}
		publish(second)
		got, err := os.Stat(path)
		if err != nil || os.SameFile(before, got) {
			t.Fatalf("same-size update did not replace the watched file: %v", err)
		}
		if got.Mode().Perm() != wantMode.Mode().Perm() {
			t.Fatalf("replacement permissions = %03o, want %03o", got.Mode().Perm(), wantMode.Mode().Perm())
		}
		publish("")
	})
	t.Run("destination-symlink-does-not-own-target", func(t *testing.T) {
		dir := t.TempDir()
		const target = "fixture.json"
		payload := []byte("same bytes")
		targetPath, path := filepath.Join(dir, target), filepath.Join(dir, name)
		if err := os.WriteFile(targetPath, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(targetPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		if err := writeFile(dir, name, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := os.Lstat(path); err != nil || !got.Mode().IsRegular() || os.SameFile(info, got) {
			t.Fatalf("destination was not independently published as a regular file: %v", err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != "same bytes" {
			t.Fatalf("published content=%q, err=%v", got, err)
		}
		if got, err := os.Stat(targetPath); err != nil || !os.SameFile(info, got) ||
			!got.ModTime().Equal(info.ModTime()) {
			t.Fatalf("publication changed the independently owned file: %v", err)
		}
		if got, err := os.ReadFile(targetPath); err != nil || string(got) != "same bytes" {
			t.Fatalf("independently owned content=%q, err=%v", got, err)
		}
	})
	t.Run("failed-publish-cleans-only-its-temp-file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, name)
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		const sibling = ".rule-set-unrelated"
		if err := os.WriteFile(filepath.Join(dir, sibling), []byte("keep me"), 0o600); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			checkPathError(t, writeFile(dir, name, []byte("rules"), 0o600), "publish rule set", path)
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 2 || entries[0].Name() != sibling ||
				entries[1].Name() != name || !entries[1].IsDir() {
				t.Fatalf("failed publication left staging or removed another entry: %v, %v", entries, err)
			}
			if got, err := os.ReadFile(filepath.Join(dir, sibling)); err != nil || string(got) != "keep me" {
				t.Fatalf("failed publication changed unrelated contents: %q, %v", got, err)
			}
		}
	})
}
