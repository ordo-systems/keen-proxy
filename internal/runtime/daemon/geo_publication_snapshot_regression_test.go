package daemon

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

const geoPublicationFixtureEpoch = 1707220800

func writeGeoPublicationFixture(t *testing.T, path string, networks map[string]string) {
	t.Helper()
	tree, err := mmdbwriter.New(mmdbwriter.Options{
		BuildEpoch: geoPublicationFixtureEpoch, DatabaseType: "geo-publication-fixture",
		RecordSize: 24, IncludeReservedNetworks: true,
	})
	require.NoError(t, err)
	for cidr, label := range networks {
		_, network, err := net.ParseCIDR(cidr)
		require.NoError(t, err)
		require.NoError(t, tree.Insert(network, mmdbtype.Map{"country": mmdbtype.Map{"iso_code": mmdbtype.String(label)}}))
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	require.NoError(t, err)
	_, writeErr := tree.WriteTo(file)
	require.NoError(t, errors.Join(writeErr, file.Close()))
}

func openGeoPublicationFixture(t *testing.T, path string) *geoip.DB {
	t.Helper()
	db, err := geoip.Open(path)
	require.NoError(t, err)
	return db
}

func requireGeoPublishedPrefixes(t *testing.T, path string, want ...string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var document struct {
		Version int
		Rules   []struct {
			CIDRs []string `json:"ip_cidr"`
		}
	}
	require.NoError(t, json.Unmarshal(raw, &document))
	require.Equal(t, 3, document.Version, "%s = %s", filepath.Base(path), raw)
	require.Len(t, document.Rules, 1, "%s = %s", filepath.Base(path), raw)
	require.Equal(t, want, document.Rules[0].CIDRs, "%s = %s", filepath.Base(path), raw)
}

func requireGeoPublicationAbsent(t *testing.T, path string) {
	t.Helper()
	_, err := os.Stat(path)
	require.ErrorIs(t, err, os.ErrNotExist, "%s: want no publication", filepath.Base(path))
}

func TestGeoRuleSetPublication(t *testing.T) {
	t.Run("country and category share a key", func(t *testing.T) {
		dir := t.TempDir()
		openSet := func(name, prefix string) *geoip.Set {
			t.Helper()
			path := filepath.Join(dir, name+".mmdb")
			writeGeoPublicationFixture(t, path, map[string]string{prefix: "US"})
			set := geoip.NewSet(geoip.Member{DB: openGeoPublicationFixture(t, path)})
			t.Cleanup(set.Close)
			return set
		}
		d := &Daemon{opt: Options{RuleSetDir: dir}}
		d.geo.set = openSet("country", "192.0.2.0/24")
		d.geo.cats = openSet("category", "198.51.100.0/24")
		d.mu.Lock()
		defer d.mu.Unlock()
		require.NoError(t, d.writeCountrySetsLocked([]string{"US"}))
		require.NoError(t, d.writeCategorySetsLocked([]string{"US"}))
		requireGeoPublishedPrefixes(t, filepath.Join(dir, "geoip-us.json"), "192.0.2.0/24")
		requireGeoPublishedPrefixes(t, filepath.Join(dir, "geocat-us.json"), "198.51.100.0/24")
	})

	for _, tc := range []struct {
		name, prefix                    string
		target, other, empty, unwritten string
		want                            []string
		write                           func(*Daemon, []string) error
	}{
		{
			name: "country", prefix: "geoip-", target: "US", other: "DE", empty: "CA", unwritten: "GB",
			want: []string{"192.0.3.0/24"}, write: (*Daemon).writeCountrySetsLocked,
		},
		{
			name: "category", prefix: "geocat-", target: "ZULU", other: "ALPHA", empty: "BRAVO", unwritten: "MIKE",
			want: []string{"192.0.2.0/23"}, write: (*Daemon).writeCategorySetsLocked,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			first, second := filepath.Join(dir, "first.mmdb"), filepath.Join(dir, "second.mmdb")
			writeGeoPublicationFixture(t, first, map[string]string{"192.0.2.0/24": tc.other})
			writeGeoPublicationFixture(t, second, map[string]string{"192.0.2.0/23": tc.target})
			var active *geoip.Set
			openMember := func(path string) geoip.Member {
				db := openGeoPublicationFixture(t, path)
				t.Cleanup(func() {
					// Before ownership transfers, this cleanup owns the reader.
					if active == nil {
						db.Close()
					}
				})
				return geoip.Member{DB: db}
			}
			active = geoip.NewSet(openMember(first), openMember(second))
			t.Cleanup(active.Close)
			badPath := filepath.Join(dir, "bad.mmdb")
			writeSharedTreeMMDB(t, badPath)
			bad := geoip.NewSet(geoip.Member{DB: openGeoPublicationFixture(t, badPath)})
			t.Cleanup(bad.Close)
			d := &Daemon{opt: Options{RuleSetDir: dir}}
			activeSet, ownErr, otherErr := &d.geo.set, &d.geo.countryErr, &d.geo.categoryErr
			if tc.name == "category" {
				activeSet, ownErr, otherErr = &d.geo.cats, &d.geo.categoryErr, &d.geo.countryErr
			}
			*activeSet = active
			*otherErr = errors.New("other kind failed tree validation")
			d.mu.Lock()
			defer d.mu.Unlock()
			pathOf := func(key string) string { return filepath.Join(dir, tc.prefix+strings.ToLower(key)+".json") }
			write := func(keys ...string) error { return tc.write(d, keys) }
			remove := func(path string) {
				t.Helper()
				require.NoError(t, os.Remove(path))
			}

			// A category with overlap is unioned; an unrequested country
			// still masks a lower-priority country's prefix. Neither writer
			// publishes files from the other kind or unrequested keys.
			require.NoError(t, write(tc.target, tc.empty))
			requireGeoPublishedPrefixes(t, pathOf(tc.target), tc.want...)
			requireGeoPublishedPrefixes(t, pathOf(tc.empty), "255.255.255.255/32")
			requireGeoPublicationAbsent(t, pathOf(tc.other))
			remove(pathOf(tc.target))

			treeErr := errors.New("requested kind failed tree validation")
			*ownErr = treeErr
			require.NoError(t, write(), "no requested sets")
			require.ErrorIs(t, write(tc.target), treeErr, "tree preflight with cached output")
			requireGeoPublicationAbsent(t, pathOf(tc.target))
			*ownErr = nil

			// A cache miss with an invalid reader must not publish the
			// earlier cached item or the missing one. A cache-only retry
			// can still republish from the previously rendered bytes.
			*activeSet = bad
			require.ErrorIs(t, write(tc.target, tc.other), geoip.ErrInvalidTree, "cache miss")
			requireGeoPublicationAbsent(t, pathOf(tc.target))
			requireGeoPublicationAbsent(t, pathOf(tc.other))
			require.NoError(t, write(tc.target), "cache-only retry")
			requireGeoPublishedPrefixes(t, pathOf(tc.target), tc.want...)
			remove(pathOf(tc.target))

			// A destination that is a directory fails after the earlier
			// request, before the later one. In particular do not sort.
			*activeSet = active
			require.NoError(t, os.Mkdir(pathOf(tc.other), 0o700))
			err := write(tc.target, tc.other, tc.unwritten)
			var pathErr *os.PathError
			require.ErrorAs(t, err, &pathErr, "failed publication: want destination error for %s", tc.other)
			require.Equal(t, pathOf(tc.other), pathErr.Path)
			require.Equal(t, "publish rule set", pathErr.Op)
			requireGeoPublishedPrefixes(t, pathOf(tc.target), tc.want...)
			requireGeoPublicationAbsent(t, pathOf(tc.unwritten))
		})
	}
}

func geoPublicationSnapshotDaemon(t *testing.T, databases ...model.GeoIPDatabase) *Daemon {
	t.Helper()
	d := &Daemon{
		log:        slog.New(slog.DiscardHandler),
		geoRuntime: geoRuntime{geoStore: &geoip.Store{Dir: t.TempDir()}},
		cfg:        &model.Config{GeoIP: model.GeoIP{Databases: databases}},
	}
	t.Cleanup(func() {
		d.geo.set.Close()
		d.geo.cats.Close()
	})
	return d
}

func writeGeoPublicationState(t *testing.T, d *Daemon, id string, state geoip.State) {
	t.Helper()
	raw, err := json.Marshal(state)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(d.geoStore.Dir, id+".json"), raw, 0o600))
}

func TestGeoDatabaseSnapshotProjection(t *testing.T) {
	t.Run("no_config", func(t *testing.T) {
		d := &Daemon{}
		raw, err := json.Marshal(d.GeoDatabases())
		require.NoError(t, err)
		require.Equal(t, "[]", string(raw))
	})
	t.Run("ordered_metadata_and_source_state", func(t *testing.T) {
		local := filepath.Join(t.TempDir(), "local.mmdb")
		d := geoPublicationSnapshotDaemon(t,
			model.GeoIPDatabase{ID: "local", File: local, Name: "Local labels", Kind: model.GeoIPKindCategory, Enabled: true},
			model.GeoIPDatabase{ID: "retry", URL: "https://geo.invalid/retry", Enabled: true},
			model.GeoIPDatabase{ID: "disabled", URL: "https://geo.invalid/disabled"},
			model.GeoIPDatabase{ID: "dbip", Enabled: true},
			model.GeoIPDatabase{ID: "replacement", URL: "https://geo.invalid/new", Enabled: true},
			model.GeoIPDatabase{ID: "unchecked", URL: "https://geo.invalid/unchecked", Enabled: true},
		)
		writeGeoPublicationFixture(t, local, map[string]string{"192.0.2.0/24": "ZULU"})
		writeGeoPublicationFixture(t, d.geoStore.Path("disabled"), map[string]string{"192.0.2.0/24": "CA"})
		writeGeoPublicationFixture(t, d.geoStore.Path("dbip"), map[string]string{"192.0.2.0/24": "US"})
		checked := time.Date(2026, 1, 21, 12, 0, 0, 0, time.UTC)
		updated := checked.Add(-time.Hour)
		writeGeoPublicationState(t, d, "local", geoip.State{Error: "local state must not be used"})
		writeGeoPublicationState(t, d, "retry", geoip.State{
			Source: "url:https://geo.invalid/retry", Version: "prior", Checked: checked, Updated: updated, Failures: 2, Error: "retry download failed",
		})
		writeGeoPublicationState(t, d, "disabled", geoip.State{
			Source: "url:https://geo.invalid/disabled", Version: "pinned", Checked: checked, Updated: updated,
		})
		writeGeoPublicationState(t, d, "dbip", geoip.State{
			Source: "url:https://download.db-ip.com/free/dbip-country-lite-{month}.mmdb.gz", Checked: checked,
		})
		writeGeoPublicationState(t, d, "replacement", geoip.State{
			Source: "url:https://geo.invalid/old", Version: "stale", Checked: checked, Updated: updated, Failures: 8, Error: "stale source error",
		})
		writeGeoPublicationState(t, d, "unchecked", geoip.State{Source: "url:https://geo.invalid/unchecked"})
		d.mu.Lock()
		d.reloadGeoLocked(d.cfg)
		d.mu.Unlock()
		require.NoError(t, os.Remove(d.geoStore.Path("dbip")))
		// Metadata for an active reader must still be present after its
		// on-disk path disappears. A later real lookup must still work.
		start := time.Now()
		got := d.GeoDatabases()
		end := time.Now()
		built := time.Unix(geoPublicationFixtureEpoch, 0).Format("2006-01-02")
		const fixtureType = "geo-publication-fixture"
		want := []GeoDatabaseInfo{
			{ID: "local", Name: "Local labels", Kind: "category", Enabled: true, Local: true, Loaded: true, Present: true, Built: built, Type: fixtureType},
			{ID: "retry", Name: "retry", Kind: "country", Enabled: true, Version: "prior", Checked: checked, Updated: updated, Failures: 2, Error: "retry download failed", Next: checked.Add(20 * time.Minute)},
			{ID: "disabled", Name: "disabled", Kind: "country", Present: true, Built: built, Type: fixtureType, Version: "pinned", Checked: checked, Updated: updated},
			{ID: "dbip", Name: "DB-IP IP to Country Lite", Builtin: true, Kind: "country", Enabled: true, Loaded: true, Present: true, Built: built, Type: fixtureType, Checked: checked, Next: checked.Add(24 * time.Hour)},
			{ID: "replacement", Name: "replacement", Kind: "country", Enabled: true, Error: "database not downloaded yet"},
			{ID: "unchecked", Name: "unchecked", Kind: "country", Enabled: true, Error: "database not downloaded yet"},
		}
		require.Len(t, got, len(want))
		for i, row := range got {
			if want[i].ID == "replacement" || want[i].ID == "unchecked" {
				assert.False(t, row.Next.Before(start), "%s next = %v; want immediate eligibility in [%v, %v]", want[i].ID, row.Next, start, end)
				assert.False(t, row.Next.After(end), "%s next = %v; want immediate eligibility in [%v, %v]", want[i].ID, row.Next, start, end)
				row.Next = time.Time{}
			}
			assert.Equal(t, want[i], row, "row %d", i)
		}
		gotLookup, err := d.LookupGeo(netip.MustParseAddr("192.0.2.1"), "")
		require.NoError(t, err)
		require.Equal(t, "dbip", gotLookup.Database)
		require.Equal(t, "US", gotLookup.Country)
		require.Equal(t, []string{"ZULU"}, gotLookup.Categories)
	})
	t.Run("snapshot_during_reload", func(t *testing.T) {
		local := filepath.Join(t.TempDir(), "local.mmdb")
		d := geoPublicationSnapshotDaemon(t, model.GeoIPDatabase{ID: "local", File: local, Enabled: true})
		writeGeoPublicationFixture(t, local, map[string]string{"192.0.2.0/24": "US"})
		reload := func() {
			d.mu.Lock()
			defer d.mu.Unlock()
			d.reloadGeoLocked(d.cfg)
		}
		reload()
		var worker sync.WaitGroup
		worker.Go(func() {
			for range 12 {
				reload()
			}
		})
		defer worker.Wait()
		for range 12 {
			got := d.GeoDatabases()
			require.Len(t, got, 1, "snapshot during reload = %+v; want loaded local database", got)
			require.Equal(t, "local", got[0].ID)
			require.True(t, got[0].Loaded)
			require.True(t, got[0].Present)
			require.Equal(t, "geo-publication-fixture", got[0].Type)
		}
	})
}
