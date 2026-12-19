package daemon

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// geoCheckEvery is how often the updater looks for databases whose check is due.
const geoCheckEvery = 10 * time.Minute

// GeoInfo summarizes the active country databases for monitoring and diagnostics.
type GeoInfo struct {
	Loaded bool   `json:"loaded"`
	Built  string `json:"built,omitempty"` // primary database build date, YYYY-MM-DD
	Type   string `json:"type,omitempty"`  // primary database type
	Error  string `json:"error,omitempty"`
	// Active counts the enabled country databases that answer lookups;
	// Categories counts the enabled category databases in use.
	Active     int `json:"active"`
	Categories int `json:"categories"`
	// Attributions lists credits required by the active databases' licenses.
	Attributions []GeoAttribution `json:"attributions,omitempty"`
}

// GeoAttribution is a license credit the UI displays while a database is in use.
type GeoAttribution struct {
	Text string `json:"text"`
	URL  string `json:"url"`
}

// GeoDatabaseInfo reports one configured database for the management page.
type GeoDatabaseInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Builtin bool   `json:"builtin"`
	Kind    string `json:"kind"` // country or category
	Enabled bool   `json:"enabled"`
	Local   bool   `json:"local"`  // custom file that is never downloaded
	Loaded  bool   `json:"loaded"` // answers lookups now
	Present bool   `json:"present"`
	Built   string `json:"built,omitempty"`
	Type    string `json:"type,omitempty"`
	Version string `json:"version,omitempty"`
	// Checked and Updated are the latest download attempt and installation.
	Checked time.Time `json:"checked,omitzero"`
	Updated time.Time `json:"updated,omitzero"`
	// Next is the next automatic check of an enabled downloadable database.
	Next     time.Time `json:"next,omitzero"`
	Failures int       `json:"failures,omitempty"`
	Error    string    `json:"error,omitempty"`
}

// GeoLookup answers a test lookup of one address.
type GeoLookup struct {
	IP string `json:"ip"`
	// Country and Database are the effective answer: the first database in
	// Results that knows the address.
	Country  string `json:"country,omitempty"`
	Database string `json:"database,omitempty"`
	// Categories are the labels of the address in the category databases.
	Categories []string          `json:"categories,omitempty"`
	Results    []GeoLookupResult `json:"results"`
}

// GeoLookupResult is one database's answer for a test lookup.
type GeoLookupResult struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Kind    string `json:"kind"`
	// Country holds the database answer: an ISO code, or a label for categories.
	Country string `json:"country,omitempty"`
	Error   string `json:"error,omitempty"`
}

// geoState is owned by Daemon and protected by d.mu.
type geoState struct {
	set                *geoip.Set        // enabled country databases that opened, in priority order
	cats               *geoip.Set        // enabled category databases that opened
	errs               map[string]string // database ID to load error of the latest reload
	invalid            map[string]bool   // enabled databases whose search tree failed CheckTree
	countryErr         error             // first tree validation error among enabled country databases
	categoryErr        error             // first tree validation error among enabled category databases
	activationFailures int               // consecutive failed recovery activations after DBs became valid
	activationNext     time.Time         // earliest time for automatic recovery activation retry
	sets               map[string][]byte // country code to geoip-<code>.json for the current set
	catSets            map[string][]byte // category label to geocat-<label>.json for the current cats
	conns              map[string]string // connection ID to server country code
	resolved           map[string]string // cached server hostname to IP mapping
}

// geoSource returns the download source of a database, or nil for local files.
func geoSource(db model.GeoIPDatabase) geoip.Source {
	if b, ok := geoip.FindBuiltin(db.ID); ok {
		return b.Source
	}
	if db.URL != "" {
		return geoip.URLSource{URL: db.URL}
	}
	return nil
}

// geoOpenError explains why a database file could not be opened.
func geoOpenError(db model.GeoIPDatabase, err error) string {
	if geoSource(db) != nil && errors.Is(err, fs.ErrNotExist) {
		return "database not downloaded yet"
	}
	if errors.Is(err, geoip.ErrInvalidTree) {
		return "database failed validation: " + err.Error()
	}
	return "database failed to open: " + err.Error()
}

func (d *Daemon) geoFile(db model.GeoIPDatabase) string {
	if db.File != "" {
		return db.File
	}
	return d.geoStore.Path(db.ID)
}

// reloadGeoLocked opens the enabled databases while d.mu is held. Databases
// that fail to open are skipped; databases whose search tree fails validation
// are rejected and recorded so rule compilation does not activate incomplete
// country or category sets.
func (d *Daemon) reloadGeoLocked(cfg *model.Config) {
	var members, cats []geoip.Member
	errs := map[string]string{}
	invalid := map[string]bool{}
	var countryErr, categoryErr error
	for _, db := range cfg.GeoIP.Databases {
		if !db.Enabled {
			continue
		}
		g, err := geoip.Open(d.geoFile(db))
		if err != nil {
			errs[db.ID] = geoOpenError(db, err)
			continue
		}
		if err := g.CheckTree(context.Background()); err != nil {
			g.Close()
			errs[db.ID] = geoOpenError(db, err)
			if errors.Is(err, geoip.ErrInvalidTree) {
				invalid[db.ID] = true
				if db.IsCategory() {
					categoryErr = cmp.Or(categoryErr, err)
				} else {
					countryErr = cmp.Or(countryErr, err)
				}
			}
			continue
		}
		if db.IsCategory() {
			cats = append(cats, geoip.Member{ID: db.ID, DB: g})
		} else {
			members = append(members, geoip.Member{ID: db.ID, DB: g})
		}
		d.log.Info("IP database loaded", "id", db.ID, "built", g.Built.Format("2006-01-02"), "type", g.Type)
	}
	d.geo.set.Close()
	d.geo.cats.Close()
	d.geo.set, d.geo.errs, d.geo.sets = geoip.NewSet(members...), errs, nil
	d.geo.cats, d.geo.catSets = geoip.NewSet(cats...), nil
	d.geo.invalid, d.geo.countryErr, d.geo.categoryErr = invalid, countryErr, categoryErr
}

// writeCountrySetsLocked writes configured geoip-<code>.json files under d.mu.
// Higher-priority databases mask lower-priority country answers.
func (d *Daemon) writeCountrySetsLocked(codes []string) error {
	if len(codes) > 0 && d.geo.countryErr != nil {
		return d.geo.countryErr
	}
	return d.writeGeoSetsLocked(codes, compile.CountryTagPrefix, &d.geo.sets, d.geo.set.Prefixes)
}

// writeCategorySetsLocked writes configured geocat-<label>.json files under d.mu,
// merging all enabled category databases.
func (d *Daemon) writeCategorySetsLocked(labels []string) error {
	if len(labels) > 0 && d.geo.categoryErr != nil {
		return d.geo.categoryErr
	}
	return d.writeGeoSetsLocked(labels, compile.CategoryTagPrefix, &d.geo.catSets, d.geo.cats.Union)
}

// writeGeoSetsLocked fills the caller's cache in one scan, then publishes in
// request order. Scanning must succeed before even cached sets are published.
func (d *Daemon) writeGeoSetsLocked(keys []string, tagPrefix string, cache *map[string][]byte, scan func([]string) (map[string][]netip.Prefix, error)) error {
	sets := *cache
	if sets == nil {
		sets = map[string][]byte{}
		*cache = sets
	}
	var missing []string
	for _, key := range keys {
		if _, ok := sets[key]; !ok {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		prefixes, err := scan(missing)
		if err != nil {
			return err
		}
		for _, key := range missing {
			sets[key] = compile.CountryRuleSet(prefixes[key])
		}
	}
	for _, key := range keys {
		name := tagPrefix + strings.ToLower(key) + ".json"
		if err := writeFile(d.opt.RuleSetDir, name, sets[key], 0o644); err != nil {
			return err
		}
	}
	return nil
}

func (d *Daemon) geoNow() time.Time {
	if d.geoStore != nil && d.geoStore.Now != nil {
		return d.geoStore.Now()
	}
	return time.Now()
}

// geoRecoveryReadyLocked reports whether every GeoIP database kind required by
// active groups in cfg has passed tree validation.
func (d *Daemon) geoRecoveryReadyLocked(cfg *model.Config) bool {
	if cfg == nil {
		return false
	}
	for _, g := range cfg.Groups {
		if d.geo.countryErr != nil {
			for range g.ActiveCountries() {
				return false
			}
		}
		if d.geo.categoryErr != nil {
			for range g.ActiveCategories() {
				return false
			}
		}
	}
	return true
}

// wakeGeo asks the updater to check databases now, for example after Apply.
func (d *Daemon) wakeGeo() {
	select {
	case d.geoWake <- struct{}{}:
	default:
	}
}

// runGeoUpdates checks due databases on the applied download route.
// Check more often than the normal interval to honor failure backoff.
func (d *Daemon) runGeoUpdates(ctx context.Context) {
	tick := time.NewTicker(geoCheckEvery)
	defer tick.Stop()
	for {
		if err := d.updateGeo(ctx, "", false); err != nil && !errors.Is(err, geoip.ErrBusy) &&
			!errors.Is(err, errGeoSuperseded) && !errors.Is(err, errGeoEngineClosed) && ctx.Err() == nil {
			d.log.Warn("IP database update failed", "err", err)
		}
		d.refreshConnCountries(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-d.geoWake:
		}
	}
}

// UpdateGeo downloads databases now, ignoring check intervals and backoff.
// An empty id updates every enabled database; a specific id may be disabled,
// so it can be tested before enabling it.
func (d *Daemon) UpdateGeo(ctx context.Context, id string) error {
	return d.updateGeo(ctx, id, true)
}

func (d *Daemon) updateGeo(ctx context.Context, id string, manual bool) error {
	if !d.geoStore.TryLock() {
		return geoip.ErrBusy
	}
	ctx, cancel := context.WithCancelCause(ctx)
	a := &geoUpdate{ctx: ctx, cancel: cancel}
	d.mu.Lock()
	if !d.geoUpdateRunningLocked() {
		d.mu.Unlock()
		cancel(nil)
		d.geoStore.Unlock()
		return context.Canceled
	}
	d.geoUpdate = a
	cfg := d.cfg
	invalid := maps.Clone(d.geo.invalid)
	var stopRun func() bool
	if d.runCtx != nil {
		stopRun = context.AfterFunc(d.runCtx, func() { cancel(context.Canceled) })
	}
	var dbs []model.GeoIPDatabase
	if cfg != nil {
		dbs = cfg.GeoIP.Databases
	}
	// Pruning uses the same snapshot as the update; an older attempt must
	// not delete a database just re-enabled or referenced by Apply.
	d.pruneGeo(dbs)
	d.mu.Unlock()
	defer d.finishGeoUpdate(a, stopRun)
	return d.checkGeoDatabases(ctx, dbs, id, manual, invalid, d.geoUpdateOptions(a, cfg))
}

// geoUpdateRunningLocked checks the daemon lifetime, not the attempt lifetime.
// Finalization may still have installed databases to load after attempt cancellation.
func (d *Daemon) geoUpdateRunningLocked() bool {
	return !d.closed && (d.runCtx == nil || d.runCtx.Err() == nil)
}

// finishGeoUpdate stops the attempt's transport before releasing its store reservation.
func (d *Daemon) finishGeoUpdate(a *geoUpdate, stopRun func() bool) {
	cause := context.Cause(a.ctx)
	a.cancel(nil)
	if stopRun != nil {
		stopRun()
	}
	if a.close != nil {
		a.close()
	}
	d.mu.Lock()
	if d.geoUpdate == a {
		d.geoUpdate = nil
	}
	d.geoStore.Unlock()
	d.mu.Unlock()
	// If Apply's first wake raced a busy manual update, check again.
	if errors.Is(cause, errGeoSuperseded) || errors.Is(cause, errGeoEngineClosed) {
		d.wakeGeo()
	}
}

// geoUpdateOptions binds one lazy transport to the starting configuration and
// serializes publication with Apply.
func (d *Daemon) geoUpdateOptions(a *geoUpdate, cfg *model.Config) geoip.UpdateOptions {
	return geoip.UpdateOptions{Publish: func(commit func() error) error {
		d.mu.Lock()
		defer d.mu.Unlock()
		if err := d.geoUpdateErrorLocked(a); err != nil {
			a.cancel(err)
			return err
		}
		return commit()
	}, OpenClient: sync.OnceValues(func() (*http.Client, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.openGeoClientLocked(a, cfg)
	})}
}

// checkGeoDatabases walks the starting configuration in order. Downloads run
// without d.mu; committed files are reconciled against the current configuration.
func (d *Daemon) checkGeoDatabases(ctx context.Context, dbs []model.GeoIPDatabase, id string, manual bool, invalid map[string]bool, opt geoip.UpdateOptions) error {
	var errs []error
	var installed []string // downloaded files that may now need loading
	reload, found := false, id == ""
	for _, db := range dbs {
		if err := context.Cause(ctx); err != nil {
			errs = append(errs, err)
			break
		}
		if id != "" && db.ID != id {
			continue
		}
		found = true
		reread, changed, err := d.checkGeoDatabase(ctx, db, id != "", manual, invalid[db.ID], opt)
		reload = reload || reread
		// A file can be installed even when saving its state fails.
		if changed {
			installed = append(installed, db.ID)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", db.DisplayName(), err))
			if ctx.Err() != nil {
				break // canceled attempts do not affect retry state or audit
			}
			d.recordGeoDownloadFailure(db, manual, err)
		} else if changed {
			d.audit("system", "IP database updated", "geoip", "ok", db.DisplayName())
		}
	}
	if !found && len(errs) == 0 {
		return fmt.Errorf("unknown database %q", id)
	}
	if err := d.reconcileGeoUpdate(ctx, manual, reload, installed); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// checkGeoDatabase distinguishes a local reread from a newly installed file.
func (d *Daemon) checkGeoDatabase(ctx context.Context, db model.GeoIPDatabase, specific, manual, invalid bool, opt geoip.UpdateOptions) (reread, changed bool, err error) {
	src := geoSource(db)
	if src == nil {
		// Local files are never downloaded; a manual update rereads them.
		return manual && db.Enabled, false, nil
	}
	if !specific && !db.Enabled || !manual && !d.geoDownloadDue(db.ID, src, invalid) {
		return false, false, nil
	}
	d.log.Info("checking IP database", "id", db.ID)
	changed, err = d.geoStore.Update(ctx, db.ID, src, opt)
	return false, changed, err
}

// geoDownloadDue bypasses normal freshness checks for invalid databases but
// still honors backoff after a failure.
func (d *Daemon) geoDownloadDue(id string, src geoip.Source, invalid bool) bool {
	if !invalid {
		return d.geoStore.Due(id, src)
	}
	st := d.geoStore.State(id)
	return st.Failures <= 0 || !d.geoNow().Before(st.Next(geoip.Interval(src)))
}

// recordGeoDownloadFailure audits only the first failure of an automatic retry series.
func (d *Daemon) recordGeoDownloadFailure(db model.GeoIPDatabase, manual bool, err error) {
	d.log.Warn("IP database download failed", "id", db.ID, "err", err)
	if manual || d.geoStore.State(db.ID).Failures == 1 {
		d.audit("system", "IP database update failed", "geoip", "warn", db.DisplayName()+": "+err.Error())
	}
}

// reconcileGeoUpdate loads committed files and updates routing or retries
// startup activation, all under the current configuration lock.
func (d *Daemon) reconcileGeoUpdate(ctx context.Context, manual, reload bool, installed []string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.geoUpdateRunningLocked() || d.cfg == nil {
		return nil
	}
	// Check enablement in the current configuration: Apply may have enabled a
	// database while its download was running.
	reloaded := reload || geoEnabled(d.cfg, installed)
	if reloaded {
		d.reloadGeoLocked(d.cfg)
		d.geo.activationFailures = 0
		d.geo.activationNext = time.Time{}
	}
	if d.startupBlocked != nil {
		return d.retryGeoActivationLocked(ctx, manual)
	}
	if !reloaded {
		return nil
	}
	out, err := d.compileLocked(d.plan.ProtectedPrefixes)
	if err != nil {
		ruleSetErr := fmt.Errorf("routing rule sets: %w", err)
		d.log.Error("IP rule sets after database update", "err", err)
		return ruleSetErr
	}
	d.log.Info("IP rule sets updated", "countries", out.Countries)
	return nil
}

// retryGeoActivationLocked retries the saved configuration only after the
// required trees are valid. Manual attempts bypass activation backoff.
func (d *Daemon) retryGeoActivationLocked(ctx context.Context, manual bool) error {
	if !d.startupGeoRecovery || d.saveDurabilityUncertain || d.recoveryConfigStale ||
		!d.geoRecoveryReadyLocked(d.cfg) {
		return nil
	}
	now := d.geoNow()
	if !manual && !d.geo.activationNext.IsZero() && now.Before(d.geo.activationNext) {
		return nil
	}
	if err := d.applyConfigLocked(ctx, d.cfg, false); err != nil {
		d.geo.activationFailures++
		d.geo.activationNext = now.Add(geoip.Backoff(d.geo.activationFailures))
		d.log.Error("activate saved configuration after IP database recovery", "reason", configFailureReason(err), "failures", d.geo.activationFailures)
		if manual {
			return fmt.Errorf("activate saved configuration: %w", err)
		}
		return nil
	}
	d.geo.activationFailures = 0
	d.geo.activationNext = time.Time{}
	return nil
}

// geoEnabled reports whether any of ids names an enabled database in cfg.
func geoEnabled(cfg *model.Config, ids []string) bool {
	for _, db := range cfg.GeoIP.Databases {
		if db.Enabled && slices.Contains(ids, db.ID) {
			return true
		}
	}
	return false
}

func (d *Daemon) legacyGeoPath() string { return filepath.Join(d.geoStore.Dir, "country.mmdb") }

// adoptLegacyGeo preserves country routing until the first download succeeds.
// If no local database references country.mmdb, it tries only the first enabled
// downloadable country database, leaving the legacy file in place if that
// destination already exists. Without update state, an adopted file is still
// checked for updates right away.
func (d *Daemon) adoptLegacyGeo(cfg *model.Config) {
	legacy := d.legacyGeoPath()
	g, err := geoip.Open(legacy)
	if err != nil {
		return
	}
	g.Close()
	for _, db := range cfg.GeoIP.Databases {
		if db.File != "" && filepath.Clean(db.File) == legacy {
			return // a local database still uses the file in place
		}
	}
	for _, db := range cfg.GeoIP.Databases {
		if !db.Enabled || db.IsCategory() || db.File != "" || geoSource(db) == nil {
			continue
		}
		if path := d.geoStore.Path(db.ID); !fileExists(path) {
			if err := os.Rename(legacy, path); err != nil {
				d.log.Warn("IP database migration failed", "id", db.ID, "err", err)
			} else {
				d.log.Info("IP database migrated", "id", db.ID)
			}
		}
		return
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// pruneGeo removes downloads of deleted databases and the single-database
// layout's country.mmdb unless a local database still points at a file.
func (d *Daemon) pruneGeo(dbs []model.GeoIPDatabase) {
	keep := map[string]bool{}
	legacy := d.legacyGeoPath()
	inUse := false
	for _, db := range dbs {
		keep[db.ID] = true
		file := filepath.Clean(db.File)
		inUse = inUse || file == legacy
		// A local entry may point at a file downloaded under another ID.
		if id, ok := strings.CutSuffix(file, ".mmdb"); ok && db.File != "" && filepath.Dir(file) == filepath.Clean(d.geoStore.Dir) {
			keep[filepath.Base(id)] = true
		}
	}
	if len(dbs) == 0 {
		return
	}
	d.geoStore.Prune(keep)
	if !inUse {
		os.Remove(legacy)
	}
}

// GeoDatabases reports every configured database in priority order,
// including disabled ones and their download state.
func (d *Daemon) GeoDatabases() []GeoDatabaseInfo {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := []GeoDatabaseInfo{}
	if d.cfg == nil {
		return out
	}
	loaded := d.loadedGeoLocked()
	for _, db := range d.cfg.GeoIP.Databases {
		src := geoSource(db)
		info := GeoDatabaseInfo{ID: db.ID, Name: db.DisplayName(), Builtin: db.IsBuiltin(), Kind: geoKind(db), Enabled: db.Enabled, Local: src == nil, Error: d.geo.errs[db.ID]}
		if g, ok := loaded[db.ID]; ok {
			info.Loaded, info.Present, info.Built, info.Type = true, true, g.Built.Format("2006-01-02"), g.Type
		} else if g, err := geoip.Open(d.geoFile(db)); err == nil {
			// Disabled databases are not kept open; read their metadata briefly.
			info.Present, info.Built, info.Type = true, g.Built.Format("2006-01-02"), g.Type
			g.Close()
		}
		if src != nil {
			d.addGeoDownloadInfoLocked(&info, src)
		}
		out = append(out, info)
	}
	return out
}

// addGeoDownloadInfoLocked reports state belonging to the configured source.
// Enabled databases with stale or absent check history are immediately due.
func (d *Daemon) addGeoDownloadInfoLocked(info *GeoDatabaseInfo, src geoip.Source) {
	st := d.geoStore.State(info.ID)
	current := st.Source == src.Key()
	if current {
		info.Version, info.Checked, info.Updated, info.Failures = st.Version, st.Checked, st.Updated, st.Failures
		if st.Error != "" {
			info.Error = st.Error
		}
	}
	if info.Enabled {
		info.Next = st.Next(geoip.Interval(src))
		if !current || info.Next.IsZero() {
			info.Next = time.Now()
		}
	}
}

// loadedGeoLocked maps IDs of open databases of both kinds to their readers.
func (d *Daemon) loadedGeoLocked() map[string]*geoip.DB {
	loaded := map[string]*geoip.DB{}
	for _, m := range append(append([]geoip.Member{}, d.geo.set.Members()...), d.geo.cats.Members()...) {
		loaded[m.ID] = m.DB
	}
	return loaded
}

func geoKind(db model.GeoIPDatabase) string {
	if db.IsCategory() {
		return geoip.KindCategory
	}
	return geoip.KindCountry
}

// LookupGeo tests an address against the enabled databases, or against one
// database by ID even when it is disabled.
func (d *Daemon) LookupGeo(ip netip.Addr, id string) (GeoLookup, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := GeoLookup{IP: ip.Unmap().String(), Results: []GeoLookupResult{}}
	if d.cfg == nil {
		return out, errors.New("configuration not loaded")
	}
	loaded := d.loadedGeoLocked()
	for _, db := range d.cfg.GeoIP.Databases {
		if id == "" && !db.Enabled || id != "" && db.ID != id {
			continue
		}
		out.appendDatabaseResult(d.lookupGeoResultLocked(ip, db, loaded))
	}
	if id != "" && len(out.Results) == 0 {
		return out, fmt.Errorf("unknown database %q", id)
	}
	return out, nil
}

// lookupGeoResultLocked borrows loaded readers and closes any new reader it opens.
func (d *Daemon) lookupGeoResultLocked(ip netip.Addr, db model.GeoIPDatabase, loaded map[string]*geoip.DB) GeoLookupResult {
	r := GeoLookupResult{ID: db.ID, Name: db.DisplayName(), Enabled: db.Enabled, Kind: geoKind(db)}
	if g, ok := loaded[db.ID]; ok {
		r.Country = g.Country(ip)
	} else if g, err := geoip.Open(d.geoFile(db)); err == nil {
		r.Country = g.Country(ip)
		g.Close()
	} else {
		r.Error = geoOpenError(db, err)
	}
	return r
}

// appendDatabaseResult retains every diagnostic but only the first country
// answer and the first occurrence of each category.
func (out *GeoLookup) appendDatabaseResult(r GeoLookupResult) {
	out.Results = append(out.Results, r)
	switch {
	case r.Country == "":
	case r.Kind == geoip.KindCategory:
		if !slices.Contains(out.Categories, r.Country) {
			out.Categories = append(out.Categories, r.Country)
		}
	case out.Country == "":
		out.Country, out.Database = r.Country, r.ID
	}
}

// refreshConnCountries resolves server countries for connection flags. Host
// lookups run without the daemon lock; database lookups hold it so a reload
// cannot close a database in use.
func (d *Daemon) refreshConnCountries(ctx context.Context) {
	d.mu.Lock()
	hosts := map[string]string{}
	for k, v := range d.serverHosts {
		hosts[k] = v
	}
	d.mu.Unlock()
	addrs := map[string]netip.Addr{}
	for id, host := range hosts {
		addr, err := netip.ParseAddr(host)
		if err != nil {
			lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			ips, lerr := net.DefaultResolver.LookupNetIP(lctx, "ip4", host)
			cancel()
			if lerr != nil || len(ips) == 0 {
				continue
			}
			addr = ips[0]
		}
		addrs[id] = addr
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	res := map[string]string{}
	for id, addr := range addrs {
		if cc, _ := d.geo.set.Country(addr); cc != "" {
			res[id] = cc
		}
	}
	d.geo.conns = res
}

func (d *Daemon) geoInfoLocked() GeoInfo {
	info := GeoInfo{}
	var errs []string
	if d.cfg != nil {
		for _, db := range d.cfg.GeoIP.Databases {
			if msg := d.geo.errs[db.ID]; msg != "" {
				errs = append(errs, db.DisplayName()+": "+msg)
			}
		}
	}
	members := d.geo.set.Members()
	info.Active, info.Categories = len(members), d.geo.cats.Len()
	if len(members) > 0 {
		info.Loaded, info.Built, info.Type = true, members[0].DB.Built.Format("2006-01-02"), members[0].DB.Type
	} else if len(errs) == 0 {
		errs = append(errs, "no enabled country databases")
	}
	for _, m := range append(append([]geoip.Member{}, members...), d.geo.cats.Members()...) {
		if b, ok := geoip.FindBuiltin(m.ID); ok && b.Attribution != "" {
			info.Attributions = append(info.Attributions, GeoAttribution{Text: b.Attribution, URL: b.AttributionURL})
		}
	}
	info.Error = strings.Join(errs, "; ")
	return info
}
