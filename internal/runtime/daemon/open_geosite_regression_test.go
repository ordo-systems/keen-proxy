package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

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
			if !errors.Is(err, tt.want) || tags != nil {
				t.Fatalf("rejected preview = %v, %v; want no tags and %v", tags, err, tt.want)
			}
			d.cfg, d.closed = cfg, false
			assertOpenGeoSiteTags(t, d)
			if _, err := file.Stat(); err != nil {
				t.Fatalf("rejected preview closed the cached file: %v", err)
			}
		})
	}
}

func TestOpenGeoSiteCacheExpiryDoesNotSlide(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, file := openGeoSiteFixture(t)
		d.geoSite.expires = time.Now().Add(time.Second)
		time.Sleep(time.Second - time.Nanosecond)
		assertOpenGeoSiteTags(t, d)
		if _, err := file.Stat(); err != nil {
			t.Fatalf("fresh preview closed the cached file: %v", err)
		}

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
	if err := os.WriteFile(dir, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	tags, err := d.PreviewGeoSite(t.Context(), openGeoSiteOtherURL)
	var diagnostic NativeSRSDiagnostic
	if tags != nil || !errors.As(err, &diagnostic) || !strings.Contains(diagnostic.Error(), "download storage") {
		t.Fatalf("preview with blocked storage = %v, %v; want a storage diagnostic", tags, err)
	}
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
	if err != nil || !slices.Equal(tags, []string{"fixture"}) {
		t.Fatalf("preview = %v, %v; want cached fixture tag", tags, err)
	}
}

func assertOpenGeoSiteDownloadFailure(t *testing.T, d *Daemon, url string) {
	t.Helper()
	tags, err := d.PreviewGeoSite(t.Context(), url)
	var diagnostic NativeSRSDiagnostic
	if tags != nil || !errors.As(err, &diagnostic) || !strings.Contains(diagnostic.Error(), "absolute HTTPS URL") {
		t.Fatalf("preview after cache miss = %v, %v; want a URL diagnostic", tags, err)
	}
	entries, err := os.ReadDir(filepath.Dir(d.nativeSRSDir))
	if err != nil || len(entries) != 0 {
		t.Fatalf("failed download left visible temporary files: %v, %v", entries, err)
	}
}

func assertOpenGeoSiteEvicted(t *testing.T, d *Daemon, file *os.File) {
	t.Helper()
	if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("eviction did not close the cached file: %v", err)
	}
	// Failed previews must not publish new evidence or erase evidence for the
	// applied URL, which remains relevant to pending scheduled refreshes.
	if applied, other := d.geoSiteGeneration(openGeoSiteFixtureURL), d.geoSiteGeneration(openGeoSiteOtherURL); applied != 1 || other != 0 {
		t.Fatalf("generations after eviction = (%d, %d); want (1, 0)", applied, other)
	}
}
