package geosrs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDownloadGeoSiteStorageAndCleanupErrors(t *testing.T) {
	t.Run("blocked_storage_dir", func(t *testing.T) {
		blocked := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(blocked, []byte("file"), 0o600); err != nil {
			t.Fatal(err)
		}
		file, catalog, err := DownloadGeoSite(t.Context(), blocked, "https://geo.example.invalid/geosite.dat", nil)
		if file != nil || catalog != nil || err == nil || !strings.Contains(err.Error(), "download storage") {
			t.Fatalf("got file=%v catalog=%v err=%v; want storage error", file, catalog, err)
		}
	})

	t.Run("failed_download_leaves_no_temp_file", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "geosite")
		file, catalog, err := DownloadGeoSite(t.Context(), dir, "fixture:invalid-url", nil)
		if file != nil || catalog != nil || err == nil {
			t.Fatalf("got file=%v catalog=%v err=%v; want URL rejection error", file, catalog, err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("failed download left visible entries: %v", entries)
		}
	})
}
