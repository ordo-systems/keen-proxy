package daemon

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/resourceexchange"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

const geoSiteCacheLifetime = 5 * time.Minute

// geoSiteDownload is temporary; the SRS store owns all durable routing data.
type geoSiteDownload struct {
	file    *os.File
	catalog *resourceexchange.GeoSite
	url     string
	expires time.Time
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
	// GeoSite can exceed the available RAM-backed /tmp on small routers.
	dir := filepath.Dir(d.nativeSRSDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, NativeSRSDiagnostic("cannot allocate GeoSite download storage")
	}
	file, err := os.CreateTemp(dir, ".geosite-*")
	if err != nil {
		return nil, NativeSRSDiagnostic("cannot allocate GeoSite download storage")
	}
	// Linux keeps the open inode readable and reclaims it if the daemon exits.
	if err := os.Remove(file.Name()); err != nil {
		file.Close()
		return nil, NativeSRSDiagnostic("cannot unlink temporary GeoSite download")
	}
	ready := false
	defer func() {
		if !ready {
			file.Close()
		}
	}()
	if err := subscription.DownloadGeoSite(ctx, url, resourceexchange.MaxGeoSiteBytes, lan, file); err != nil {
		return nil, NativeSRSDiagnostic(err.Error())
	}
	info, err := file.Stat()
	if err != nil {
		return nil, NativeSRSDiagnostic("cannot inspect GeoSite download")
	}
	catalog, err := resourceexchange.ReadGeoSite(file, info.Size())
	if err != nil {
		return nil, NativeSRSDiagnostic(err.Error())
	}
	d.geoSite = geoSiteDownload{file: file, catalog: catalog, url: url, expires: time.Now().Add(geoSiteCacheLifetime)}
	ready = true
	return catalog, nil
}

func (d *Daemon) closeGeoSite() {
	if d.geoSite.file != nil {
		d.geoSite.file.Close()
	}
	d.geoSite = geoSiteDownload{}
}
