package api

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadTokenRetainsExistingPlaceholder(t *testing.T) {
	const placeholder = "synthetic test placeholder"
	const fixture = " \t" + placeholder + "\r\n"
	path := filepath.Join(t.TempDir(), "placeholder.txt")
	if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}

	got, created, err := LoadToken(path)
	if got != placeholder || created || err != nil {
		t.Errorf("LoadToken: placeholder matched = %t, created = %t, error = %v; want true, false, nil",
			got == placeholder, created, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != fixture {
		t.Error("loading the existing placeholder changed its file contents")
	}
}
