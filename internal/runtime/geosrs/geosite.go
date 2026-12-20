package geosrs

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/resourceexchange"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
)

// GeoSiteCacheLifetime bounds how long an indexed GeoSite DAT stays open.
const GeoSiteCacheLifetime = 5 * time.Minute

// DownloadGeoSite downloads and indexes a GeoSite DAT into an unlinked
// temporary file under storageDir. On success the caller owns the returned
// file and must close it when the catalog is no longer needed.
func DownloadGeoSite(ctx context.Context, storageDir, url string, lan []string) (*os.File, *resourceexchange.GeoSite, error) {
	// GeoSite can exceed the available RAM-backed /tmp on small routers.
	if err := os.MkdirAll(storageDir, 0o700); err != nil {
		return nil, nil, errors.New("cannot allocate GeoSite download storage")
	}
	file, err := os.CreateTemp(storageDir, ".geosite-*")
	if err != nil {
		return nil, nil, errors.New("cannot allocate GeoSite download storage")
	}
	ready := false
	defer func() {
		if !ready {
			file.Close()
		}
	}()
	// Linux keeps the open inode readable and reclaims it if the daemon exits.
	if err := os.Remove(file.Name()); err != nil {
		return nil, nil, errors.New("cannot unlink temporary GeoSite download")
	}
	if err := subscription.DownloadGeoSite(ctx, url, resourceexchange.MaxGeoSiteBytes, lan, file); err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, nil, errors.New("cannot inspect GeoSite download")
	}
	catalog, err := resourceexchange.ReadGeoSite(file, info.Size())
	if err != nil {
		return nil, nil, err
	}
	ready = true
	return file, catalog, nil
}
