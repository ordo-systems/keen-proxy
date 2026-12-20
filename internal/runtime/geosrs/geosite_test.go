package geosrs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDownloadGeoSiteStorageAndCleanupErrors(t *testing.T) {
	t.Run("blocked_storage_dir", func(t *testing.T) {
		blocked := filepath.Join(t.TempDir(), "not-a-dir")
		require.NoError(t, os.WriteFile(blocked, []byte("file"), 0o600))
		file, catalog, err := DownloadGeoSite(t.Context(), blocked, "https://geo.example.invalid/geosite.dat", nil)
		require.Nil(t, file)
		require.Nil(t, catalog)
		require.ErrorContains(t, err, "download storage")
	})

	t.Run("failed_download_leaves_no_temp_file", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "geosite")
		file, catalog, err := DownloadGeoSite(t.Context(), dir, "fixture:invalid-url", nil)
		require.Nil(t, file)
		require.Nil(t, catalog)
		require.Error(t, err)
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Empty(t, entries, "failed download left visible entries")
	})
}
