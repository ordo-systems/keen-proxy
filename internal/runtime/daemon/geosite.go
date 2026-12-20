package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/resourceexchange"
	"github.com/ordo-systems/keen-proxy/internal/runtime/geosrs"
)

const geoSiteCacheLifetime = geosrs.GeoSiteCacheLifetime

// geoSiteDownload is temporary; the SRS store owns all durable routing data.
type geoSiteDownload struct {
	geoSiteSnapshot
	file    *os.File
	catalog *resourceexchange.GeoSite
	expires time.Time
}

// geoSiteSnapshot identifies a successful index without keeping its DAT alive.
type geoSiteSnapshot struct {
	url        string
	generation uint64
}

// PreviewGeoSite lists tags without touching the configuration or active policy.
func (d *Daemon) PreviewGeoSite(ctx context.Context, url string) ([]string, error) {
	if !d.nativeSRSWork.TryLock() {
		return nil, ErrNativeSRSBusy
	}
	defer d.nativeSRSWork.Unlock()
	catalog, err := d.openGeoSite(ctx, url)
	if err != nil {
		return nil, err
	}
	return catalog.Tags(), nil
}

// StageGeoSite prepares a verified local SRS for the usual draft Apply.
func (d *Daemon) StageGeoSite(ctx context.Context, url string, tags []string) (string, error) {
	if !d.nativeSRSWork.TryLock() {
		return "", ErrNativeSRSBusy
	}
	defer d.nativeSRSWork.Unlock()
	return d.stageGeoSite(ctx, url, tags)
}

func (d *Daemon) stageGeoSite(ctx context.Context, url string, tags []string) (string, error) {
	if err := model.ValidateGeoSiteTags(tags); err != nil {
		return "", NativeSRSDiagnostic(err.Error())
	}
	catalog, err := d.openGeoSite(ctx, url)
	if err != nil {
		return "", err
	}
	data, err := catalog.Compile(tags)
	if err != nil {
		var unavailable *resourceexchange.GeoSiteTagUnavailableError
		if errors.As(err, &unavailable) {
			return "", err
		}
		return "", NativeSRSDiagnostic(err.Error())
	}
	return d.stageNativeSRS(ctx, data)
}

// openGeoSite runs with nativeSRSWork held. Preview, staging and scheduled
// refreshes share the same short-lived snapshot while operating on one URL.
func (d *Daemon) openGeoSite(ctx context.Context, url string) (*resourceexchange.GeoSite, error) {
	d.mu.Lock()
	if err := d.applyAdmissionLocked(ctx); err != nil {
		d.mu.Unlock()
		return nil, err
	}
	if d.cfg == nil {
		d.mu.Unlock()
		return nil, ErrConfigStarting
	}
	lan := d.cfg.LAN.IngressInterfaces()
	d.mu.Unlock()
	if d.geoSite.file != nil && d.geoSite.url == url && time.Now().Before(d.geoSite.expires) {
		return d.geoSite.catalog, nil
	}
	d.closeGeoSite()
	return d.downloadGeoSite(ctx, url, lan)
}

// downloadGeoSite owns the temporary file until it publishes a readable catalog.
func (d *Daemon) downloadGeoSite(ctx context.Context, url string, lan []string) (*resourceexchange.GeoSite, error) {
	file, catalog, err := geosrs.DownloadGeoSite(ctx, filepath.Dir(d.nativeSRSDir), url, lan)
	if err != nil {
		d.logFeedDestinationDenied("geosite", err)
		return nil, NativeSRSDiagnostic(err.Error())
	}
	d.cacheGeoSite(geoSiteDownload{geoSiteSnapshot: geoSiteSnapshot{url: url}, file: file, catalog: catalog, expires: time.Now().Add(geoSiteCacheLifetime)})
	return catalog, nil
}

// cacheGeoSite publishes a fully indexed download with nativeSRSWork held.
func (d *Daemon) cacheGeoSite(download geoSiteDownload) {
	d.closeGeoSite()
	d.geoSiteSequence++
	download.generation = d.geoSiteSequence
	d.geoSite = download
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg != nil && d.cfg.GeoSiteURL == download.url {
		d.geoSiteLastApplied = download.geoSiteSnapshot
	}
}

// geoSiteGeneration also sees the last applied catalog download after the
// cache expires or a preview for an unrelated URL replaces it.
func (d *Daemon) geoSiteGeneration(url string) uint64 {
	if d.geoSite.url == url {
		return d.geoSite.generation
	}
	if d.geoSiteLastApplied.url == url {
		return d.geoSiteLastApplied.generation
	}
	return 0
}

func (d *Daemon) closeGeoSite() {
	if d.geoSite.file != nil {
		d.geoSite.file.Close()
	}
	d.geoSite = geoSiteDownload{}
}
