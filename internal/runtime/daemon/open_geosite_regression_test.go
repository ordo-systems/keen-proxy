package daemon

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// Neither URL can reach the downloader's HTTP transport, even on a cache miss.
const (
	openGeoSiteFixtureURL = "fixture:catalog"
	openGeoSiteOtherURL   = "fixture:other"
)

func TestOpenGeoSiteAdmissionPreservesCache(t *testing.T) {
	tests := []struct {
		name     string
		cancel   bool
		closed   bool
		starting bool
		want     error
	}{
		{name: "request canceled", cancel: true, want: context.Canceled},
		{name: "stopping takes precedence", cancel: true, closed: true, want: errDaemonStopping},
		{name: "configuration starting", starting: true, want: ErrConfigStarting},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, file := openGeoSiteFixture(t)
			cfg := d.cfg
			d.closed = tt.closed
			if tt.starting {
				d.cfg = nil
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.cancel {
				cancel()
			}
			tags, err := d.PreviewGeoSite(ctx, openGeoSiteFixtureURL)
			require.ErrorIs(t, err, tt.want, "rejected preview")
			require.Nil(t, tags, "rejected preview")
			d.cfg, d.closed = cfg, false
			assertOpenGeoSiteTags(t, d)
			_, err = file.Stat()
			require.NoError(t, err, "rejected preview closed the cached file")
		})
	}
}

func TestOpenGeoSiteCacheExpiryDoesNotSlide(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, file := openGeoSiteFixture(t)
		d.geoSite.expires = time.Now().Add(time.Second)
		time.Sleep(time.Second - time.Nanosecond)
		assertOpenGeoSiteTags(t, d)
		_, err := file.Stat()
		require.NoError(t, err, "fresh preview closed the cached file")

		time.Sleep(time.Nanosecond)
		assertOpenGeoSiteDownloadFailure(t, d, openGeoSiteFixtureURL)
		assertOpenGeoSiteEvicted(t, d, file)
		// Expiry followed by a failed download must never serve stale tags.
		assertOpenGeoSiteDownloadFailure(t, d, openGeoSiteFixtureURL)
	})
}

func TestOpenGeoSiteDifferentURLFailureEvictsFreshCache(t *testing.T) {
	d, file := openGeoSiteFixture(t)
	assertOpenGeoSiteTags(t, d)
	assertOpenGeoSiteDownloadFailure(t, d, openGeoSiteOtherURL)
	assertOpenGeoSiteEvicted(t, d, file)
	assertOpenGeoSiteDownloadFailure(t, d, openGeoSiteFixtureURL)
}

func TestOpenGeoSiteEvictsBeforeStorageFailure(t *testing.T) {
	d, file := openGeoSiteFixture(t)
	dir := filepath.Dir(d.nativeSRSDir)
	require.NoError(t, os.WriteFile(dir, []byte("not a directory"), 0o600))
	tags, err := d.PreviewGeoSite(t.Context(), openGeoSiteOtherURL)
	var diagnostic NativeSRSDiagnostic
	require.Nil(t, tags, "preview with blocked storage")
	require.ErrorAs(t, err, &diagnostic, "preview with blocked storage")
	require.Contains(t, diagnostic.Error(), "download storage", "preview with blocked storage")
	assertOpenGeoSiteEvicted(t, d, file)
}

func openGeoSiteFixture(t *testing.T) (*Daemon, *os.File) {
	t.Helper()
	d := &Daemon{
		cfg:        &model.Config{GeoSiteURL: openGeoSiteFixtureURL},
		geoRuntime: geoRuntime{nativeSRSDir: filepath.Join(t.TempDir(), "downloads", "srs")},
	}
	installTestGeoSite(t, d, openGeoSiteFixtureURL, map[string]string{"fixture": "cached.example"})
	t.Cleanup(d.closeGeoSite)
	return d, d.geoSite.file
}

func assertOpenGeoSiteTags(t *testing.T, d *Daemon) {
	t.Helper()
	tags, err := d.PreviewGeoSite(t.Context(), openGeoSiteFixtureURL)
	require.NoError(t, err, "preview")
	require.Equal(t, []string{"fixture"}, tags, "preview")
}

func assertOpenGeoSiteDownloadFailure(t *testing.T, d *Daemon, url string) {
	t.Helper()
	tags, err := d.PreviewGeoSite(t.Context(), url)
	var diagnostic NativeSRSDiagnostic
	require.Nil(t, tags, "preview after cache miss")
	require.ErrorAs(t, err, &diagnostic, "preview after cache miss")
	require.Contains(t, diagnostic.Error(), "absolute HTTPS URL", "preview after cache miss")
	entries, err := os.ReadDir(filepath.Dir(d.nativeSRSDir))
	require.NoError(t, err, "failed download left visible temporary files")
	require.Empty(t, entries, "failed download left visible temporary files")
}

func assertOpenGeoSiteEvicted(t *testing.T, d *Daemon, file *os.File) {
	t.Helper()
	_, err := file.Stat()
	require.ErrorIs(t, err, os.ErrClosed, "eviction did not close the cached file")
	// Failed previews must not publish new evidence or erase evidence for the
	// applied URL, which remains relevant to pending scheduled refreshes.
	require.Equal(t, uint64(1), d.geoSiteGeneration(openGeoSiteFixtureURL), "applied generation after eviction")
	require.Equal(t, uint64(0), d.geoSiteGeneration(openGeoSiteOtherURL), "other generation after eviction")
}
