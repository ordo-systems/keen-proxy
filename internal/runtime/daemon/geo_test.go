package daemon

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip/geoiptest"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func writeGeo(t *testing.T, path string, nets map[string]string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	require.NoError(t, geoiptest.WriteTestDB(path, nets))
}

// Lookups follow database priority; a disabled database can be downloaded
// and tested without joining the active set.
func TestGeoLookupAndDisabledDatabase(t *testing.T) {
	d := New(Options{RuleSetDir: filepath.Join(t.TempDir(), "rule-sets")})
	writeGeo(t, d.geoStore.Path("dbip"), map[string]string{"10.0.0.0/24": "RU"})
	// A fresh check keeps the built-in from reaching the network.
	dbip, _ := geoip.FindBuiltin("dbip")
	state, _ := json.Marshal(geoip.State{Source: dbip.Source.Key(), Checked: time.Now()})
	os.WriteFile(filepath.Join(d.geoStore.Dir, "dbip.json"), state, 0o644)
	local := filepath.Join(t.TempDir(), "local.mmdb")
	writeGeo(t, local, map[string]string{"10.0.0.0/22": "FI"})
	remote := filepath.Join(t.TempDir(), "remote.mmdb")
	writeGeo(t, remote, map[string]string{"10.0.0.0/8": "DE"})
	raw, _ := os.ReadFile(remote)
	hits := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; w.Write(raw) }))
	defer srv.Close()
	d.geoStore.Client = srv.Client()

	cfg := &model.Config{GeoIP: model.GeoIP{Databases: []model.GeoIPDatabase{
		{ID: "dbip", Enabled: true},
		{ID: "local", Name: "Local", File: local, Enabled: true},
		{ID: "remote", URL: srv.URL + "/r.mmdb"},
	}}}
	d.mu.Lock()
	d.cfg = cfg
	d.reloadGeoLocked(cfg)
	d.mu.Unlock()

	res, err := d.LookupGeo(netip.MustParseAddr("10.0.1.1"), "")
	require.NoError(t, err, "all enabled")
	require.Equal(t, "FI", res.Country, "all enabled: %+v", res)
	require.Equal(t, "local", res.Database, "all enabled: %+v", res)
	require.Len(t, res.Results, 2, "all enabled: %+v", res)
	require.Empty(t, res.Results[0].Country, "all enabled: %+v", res)
	res, _ = d.LookupGeo(netip.MustParseAddr("10.0.0.1"), "")
	require.Equal(t, "RU", res.Country, "priority: %+v", res)
	require.Equal(t, "dbip", res.Database, "priority: %+v", res)
	res, _ = d.LookupGeo(netip.MustParseAddr("10.0.1.1"), "remote")
	require.Contains(t, res.Results[0].Error, "not downloaded", "before download: %+v", res)
	p, err := d.geo.set.Prefixes([]string{"FI"})
	require.NoError(t, err, "country sets")
	require.Len(t, p["FI"], 2, "country sets: %v", p)
	require.Equal(t, "10.0.1.0/24", p["FI"][0].String(), "country sets: %v", p)
	require.Equal(t, "10.0.2.0/23", p["FI"][1].String(), "country sets: %v", p)

	// Automatic checks skip disabled databases.
	require.NoError(t, d.updateGeo(context.Background(), "", false), "automatic")
	require.Zero(t, hits, "automatic hits")
	require.NoError(t, d.UpdateGeo(context.Background(), "remote"), "manual download")
	require.Equal(t, 1, hits, "manual download hits")
	res, _ = d.LookupGeo(netip.MustParseAddr("10.0.1.1"), "remote")
	require.Equal(t, "DE", res.Country, "disabled database: %+v", res)
	require.False(t, res.Results[0].Enabled, "disabled database: %+v", res)
	require.Equal(t, 2, d.geo.set.Len(), "disabled database must not affect routing")
	infos := d.GeoDatabases()
	require.Len(t, infos, 3, "state: %+v", infos)
	require.True(t, infos[2].Present, "state: %+v", infos)
	require.False(t, infos[2].Loaded, "state: %+v", infos)
	require.True(t, infos[2].Next.IsZero(), "state: %+v", infos)
	require.Equal(t, "Local", infos[1].Name, "state: %+v", infos)
	require.True(t, infos[1].Local, "state: %+v", infos)
	require.Error(t, d.UpdateGeo(context.Background(), "nope"), "unknown database")
	_, err = d.LookupGeo(netip.MustParseAddr("10.0.1.1"), "nope")
	require.Error(t, err, "unknown database in lookup")

	// Removing a custom database deletes its download on the next check.
	d.mu.Lock()
	d.cfg = &model.Config{GeoIP: model.GeoIP{Databases: cfg.GeoIP.Databases[:2]}}
	d.mu.Unlock()
	d.updateGeo(context.Background(), "", false)
	_, err = os.Stat(d.geoStore.Path("remote"))
	require.Error(t, err, "file of removed database remains")
	_, err = os.Stat(d.geoStore.Path("dbip"))
	require.NoError(t, err, "built-in database file was removed")
	info := d.geoInfoLocked()
	require.True(t, info.Loaded, "summary: %+v", info)
	require.Equal(t, 2, info.Active, "summary: %+v", info)
	require.Len(t, info.Attributions, 1, "summary: %+v", info)
}

// Category databases never answer country lookups; their labels are unioned
// into geocat-<label>.json and reported separately by test lookups.
func TestGeoCategoryDatabases(t *testing.T) {
	d := New(Options{RuleSetDir: filepath.Join(t.TempDir(), "rule-sets")})
	country := filepath.Join(t.TempDir(), "country.mmdb")
	writeGeo(t, country, map[string]string{"10.0.0.0/16": "RU"})
	blocked := filepath.Join(t.TempDir(), "blocked.mmdb")
	writeGeo(t, blocked, map[string]string{"10.0.1.0/24": "RU-BLOCKED"})
	extra := filepath.Join(t.TempDir(), "extra.mmdb")
	writeGeo(t, extra, map[string]string{"10.0.2.0/24": "RU-BLOCKED", "10.0.1.0/24": "TELEGRAM"})
	cfg := &model.Config{GeoIP: model.GeoIP{Databases: []model.GeoIPDatabase{
		{ID: "cat1", File: blocked, Kind: model.GeoIPKindCategory, Enabled: true},
		{ID: "local", File: country, Enabled: true},
		{ID: "cat2", File: extra, Kind: model.GeoIPKindCategory, Enabled: true},
	}}}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cfg = cfg
	d.reloadGeoLocked(cfg)
	cc, id := d.geo.set.Country(netip.MustParseAddr("10.0.1.1"))
	require.Equal(t, "RU", cc)
	require.Equal(t, "local", id)
	os.MkdirAll(d.opt.RuleSetDir, 0o755)
	require.NoError(t, d.writeCategorySetsLocked([]string{"RU-BLOCKED"}))
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "geocat-ru-blocked.json"))
	require.NoError(t, err, "category set")
	require.Contains(t, string(raw), "10.0.1.0/24", "category set")
	require.Contains(t, string(raw), "10.0.2.0/24", "category set")
	d.mu.Unlock()
	res, err := d.LookupGeo(netip.MustParseAddr("10.0.1.1"), "")
	d.mu.Lock()
	require.NoError(t, err, "lookup")
	require.Equal(t, "RU", res.Country, "lookup: %+v", res)
	require.Equal(t, "local", res.Database, "lookup: %+v", res)
	require.Equal(t, []string{"RU-BLOCKED", "TELEGRAM"}, res.Categories, "lookup: %+v", res)
	require.Equal(t, "category", res.Results[0].Kind, "lookup: %+v", res)
	info := d.geoInfoLocked()
	require.Equal(t, 1, info.Active, "summary: %+v", info)
	require.Equal(t, 2, info.Categories, "summary: %+v", info)
}

// An upgraded router keeps the single-database layout's file until the first
// download, and local entries keep managed files they point at.
func TestGeoLegacyFileAndPrune(t *testing.T) {
	d := New(Options{RuleSetDir: filepath.Join(t.TempDir(), "rule-sets")})
	legacy := filepath.Join(d.geoStore.Dir, "country.mmdb")
	writeGeo(t, legacy, map[string]string{"10.0.0.0/8": "RU"})
	cfg := &model.Config{GeoIP: model.GeoIP{Databases: []model.GeoIPDatabase{
		{ID: "local", File: filepath.Join(t.TempDir(), "missing.mmdb"), Enabled: true},
		{ID: "cat", URL: "https://geo.example/cat.mmdb", Kind: model.GeoIPKindCategory, Enabled: true},
		{ID: "dbip", Enabled: true},
	}}}
	d.mu.Lock()
	d.adoptLegacyGeo(cfg)
	d.reloadGeoLocked(cfg)
	d.mu.Unlock()
	cc, id := d.geo.set.Country(netip.MustParseAddr("10.1.1.1"))
	require.Equal(t, "RU", cc, "adopted database")
	require.Equal(t, "dbip", id, "adopted database")
	_, err := os.Stat(legacy)
	require.Error(t, err, "legacy file remains")

	// A local entry points at a file downloaded under a removed ID.
	writeGeo(t, d.geoStore.Path("old"), map[string]string{"10.0.0.0/8": "FI"})
	os.WriteFile(filepath.Join(d.geoStore.Dir, "old.json"), []byte("{}"), 0o600)
	d.pruneGeo([]model.GeoIPDatabase{{ID: "mine", File: d.geoStore.Path("old"), Enabled: true}})
	_, err = os.Stat(d.geoStore.Path("old"))
	require.NoError(t, err, "referenced managed file was pruned")
}

// A download reloads databases enabled by an Apply that ran meanwhile, and
// rule-set failures after an update reach the caller.
func TestGeoUpdateUsesCurrentConfig(t *testing.T) {
	ruleSets := filepath.Join(t.TempDir(), "rule-sets")
	d := New(Options{RuleSetDir: ruleSets})
	remote := filepath.Join(t.TempDir(), "remote.mmdb")
	writeGeo(t, remote, map[string]string{"10.0.0.0/8": "DE"})
	raw, _ := os.ReadFile(remote)
	off, err := model.Parse([]byte("{}"))
	require.NoError(t, err)
	on := *off
	off.GeoIP.Databases = []model.GeoIPDatabase{{ID: "remote"}}
	on.GeoIP.Databases = []model.GeoIPDatabase{{ID: "remote", Enabled: true}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		d.cfg = &on
		d.mu.Unlock()
		w.Write(raw)
	}))
	defer srv.Close()
	off.GeoIP.Databases[0].URL = srv.URL + "/r.mmdb"
	on.GeoIP.Databases[0].URL = off.GeoIP.Databases[0].URL
	d.geoStore.Client = srv.Client()
	d.mu.Lock()
	d.cfg = off
	d.mu.Unlock()
	// A file in place of the rule-set directory makes compilation fail.
	os.WriteFile(ruleSets, nil, 0o644)

	err = d.UpdateGeo(context.Background(), "remote")
	require.ErrorContains(t, err, "routing rule sets", "want rule-set error")
	cc, id := d.geo.set.Country(netip.MustParseAddr("10.1.1.1"))
	require.Equal(t, "DE", cc, "database enabled during download is not loaded")
	require.Equal(t, "remote", id, "database enabled during download is not loaded")
}

// A local database pointing at the legacy file keeps it in place.
func TestGeoLegacyFileUsedLocally(t *testing.T) {
	d := New(Options{RuleSetDir: filepath.Join(t.TempDir(), "rule-sets")})
	legacy := filepath.Join(d.geoStore.Dir, "country.mmdb")
	writeGeo(t, legacy, map[string]string{"10.0.0.0/8": "RU"})
	cfg := &model.Config{GeoIP: model.GeoIP{Databases: []model.GeoIPDatabase{
		{ID: "dbip", Enabled: true},
		{ID: "local", File: legacy, Enabled: true},
	}}}
	d.adoptLegacyGeo(cfg)
	_, err := os.Stat(legacy)
	require.NoError(t, err, "legacy file used by a local database was moved")
	_, err = os.Stat(d.geoStore.Path("dbip"))
	require.Error(t, err, "legacy file was adopted by dbip")
}

// A database installed before its state save failed is still loaded.
func TestGeoUpdateLoadsFileDespiteStateError(t *testing.T) {
	d := New(Options{RuleSetDir: filepath.Join(t.TempDir(), "rule-sets")})
	remote := filepath.Join(t.TempDir(), "remote.mmdb")
	writeGeo(t, remote, map[string]string{"10.0.0.0/8": "DE"})
	raw, _ := os.ReadFile(remote)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(raw) }))
	defer srv.Close()
	d.geoStore.Client = srv.Client()
	cfg, err := model.Parse([]byte("{}"))
	require.NoError(t, err)
	cfg.GeoIP.Databases = []model.GeoIPDatabase{{ID: "remote", URL: srv.URL + "/r.mmdb", Enabled: true}}
	d.mu.Lock()
	d.cfg = cfg
	d.mu.Unlock()
	// A directory in place of the state file makes saving it fail.
	os.MkdirAll(filepath.Join(d.geoStore.Dir, "remote.json"), 0o755)

	require.Error(t, d.UpdateGeo(context.Background(), "remote"), "want state save error")
	cc, id := d.geo.set.Country(netip.MustParseAddr("10.1.1.1"))
	require.Equal(t, "DE", cc, "installed database is not loaded")
	require.Equal(t, "remote", id, "installed database is not loaded")
}

// writeSharedTreeMMDB writes a small finite IPv4 MMDB whose search tree shares
// children (12 nodes, 4096 leaves), so it opens normally but fails CheckTree.
func writeSharedTreeMMDB(t *testing.T, path string) {
	t.Helper()
	const count = 12
	var b bytes.Buffer
	for i := range count {
		ptr := uint32(i + 1)
		if i == count-1 {
			ptr = count + 16 // data record offset
		}
		rec := []byte{byte(ptr >> 16), byte(ptr >> 8), byte(ptr)}
		b.Write(rec)
		b.Write(rec)
	}
	str := func(s string) { b.WriteByte(0x40 | byte(len(s))); b.WriteString(s) }
	u16 := func(v uint16) { b.Write([]byte{0xA2, byte(v >> 8), byte(v)}) }
	b.Write(make([]byte, 16))
	b.WriteByte(0xE1)
	str("country")
	b.WriteByte(0xE1)
	str("iso_code")
	str("RU")
	b.WriteString("\xAB\xCD\xEFMaxMind.com")
	b.WriteByte(0xE9)
	str("node_count")
	b.WriteByte(0xC4)
	b.Write(binary.BigEndian.AppendUint32(nil, count))
	str("record_size")
	u16(24)
	str("ip_version")
	u16(4)
	str("database_type")
	str("fixture")
	str("languages")
	b.Write([]byte{0x00, 0x04})
	str("binary_format_major_version")
	u16(2)
	str("binary_format_minor_version")
	u16(0)
	str("build_epoch")
	b.Write([]byte{0x08, 0x02})
	b.Write(binary.BigEndian.AppendUint64(nil, 1))
	str("description")
	b.WriteByte(0xE0)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, b.Bytes(), 0o600))
}

func TestColdStartInvalidGeoIPRecoversViaAutoUpdate(t *testing.T) {
	holdMemoryLimit(t)
	ctx, cancel := context.WithCancel(context.Background())

	goodPath := filepath.Join(t.TempDir(), "good.mmdb")
	writeGeo(t, goodPath, map[string]string{"10.0.0.0/24": "RU"})
	goodRaw, err := os.ReadFile(goodPath)
	require.NoError(t, err)

	allowGood := make(chan struct{})
	sawConditional := make(chan bool, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-allowGood:
		case <-r.Context().Done():
			return
		}
		select {
		case sawConditional <- (r.Header.Get("If-None-Match") != ""):
		default:
		}
		w.Write(goodRaw)
	}))
	defer srv.Close()

	cfg := quietConfig(t)
	cfg.Groups = []model.Group{{Name: "ru", Target: model.TargetDirect, Countries: []string{"RU"}}}
	cfg.GeoIP.Databases = []model.GeoIPDatabase{{
		ID:      "custom",
		Name:    "Custom",
		URL:     srv.URL + "/db.mmdb",
		Enabled: true,
	}}
	path := writeSavedConfig(t, cfg)

	runner := &recoveryFirewall{jumps: make(map[[3]string]bool), chains: make(map[[2]string]bool)}
	d := newMemoryDaemon(t, path, runner)
	d.geoStore.Client = srv.Client()
	d.log = slog.New(journal.NewHandler(slog.NewTextHandler(io.Discard, nil), d.Journal(journal.System)))

	// Pre-populate a stored DB that fails CheckTree along with fresh metadata so
	// recovery must not wait for CheckInterval or send If-None-Match.
	writeSharedTreeMMDB(t, d.geoStore.Path("custom"))
	freshState, _ := json.Marshal(geoip.State{
		Source:  geoip.URLSource{URL: srv.URL + "/db.mmdb"}.Key(),
		URL:     srv.URL + "/db.mmdb",
		ETag:    `"bad"`,
		Checked: time.Now(),
	})
	require.NoError(t, os.WriteFile(filepath.Join(d.geoStore.Dir, "custom.json"), freshState, 0o600))

	blocked := make(chan struct{}, 1)
	d.opt.OnStartupBlocked = func() { blocked <- struct{}{} }
	d.opt.OnStartupActive = func() { assert.Fail(t, "active startup callback fired with invalid GeoIP database") }

	errC := make(chan error, 1)
	stop := sync.OnceFunc(func() { stopDaemon(t, cancel, errC) })
	t.Cleanup(stop)
	go func() { errC <- d.Run(ctx); close(errC) }()

	select {
	case <-blocked:
	case err := <-errC:
		require.FailNowf(t, "daemon exited instead of entering management-only recovery", "%v", err)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "management-only startup callback did not fire")
	}

	// Management is available while interception remains inactive.
	status := d.Status(ctx)
	require.False(t, status.Firewall, "interception must stay inactive during GeoIP recovery: %+v", status)
	require.Empty(t, status.DNS, "interception must stay inactive during GeoIP recovery: %+v", status)
	require.False(t, status.GeoIP.Loaded, "status must report GeoIP validation error: %+v", status.GeoIP)
	require.Contains(t, status.GeoIP.Error, geoip.ErrTooManyNetworks.Error(), "status must report GeoIP validation error: %+v", status.GeoIP)
	_, _, running := d.eng.Outbound(model.TargetDirect)
	require.False(t, running, "engine must not run during management-only GeoIP recovery")
	require.Empty(t, runner.jumps, "firewall jumps must stay empty during recovery")
	dbs := d.GeoDatabases()
	require.NotEmpty(t, dbs, "GeoDatabases must expose invalid stored DB")
	require.Equal(t, "custom", dbs[0].ID, "GeoDatabases must expose invalid stored DB: %+v", dbs)
	require.False(t, dbs[0].Loaded, "GeoDatabases must expose invalid stored DB: %+v", dbs)
	require.True(t, dbs[0].Present, "GeoDatabases must expose invalid stored DB: %+v", dbs)
	require.Contains(t, dbs[0].Error, geoip.ErrTooManyNetworks.Error(), "GeoDatabases must expose invalid stored DB: %+v", dbs)
	require.Contains(t, lastAudit(t, d, "Start keenProxy without interception"), geoip.ErrTooManyNetworks.Error(), "startup audit missing validation reason")

	// Unblock automatic recovery update in runGeoUpdates.
	close(allowGood)

	deadline := time.Now().Add(5 * time.Second)
	for {
		st := d.Status(ctx)
		if st.Firewall && st.DNS != "" && st.GeoIP.Loaded && st.GeoIP.Error == "" {
			break
		}
		if time.Now().After(deadline) {
			require.FailNowf(t, "automatic GeoIP recovery did not activate interception", "%+v", st)
		}
		time.Sleep(20 * time.Millisecond)
	}
	require.False(t, <-sawConditional, "recovery download sent If-None-Match for an invalid stored database")
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "geoip-ru.json"))
	require.NoError(t, err, "recovered country rule set")
	require.Contains(t, string(raw), "10.0.0.0/24", "recovered country rule set missing expected prefix")
}

func TestColdStartInvalidLocalGeoIPRecoversViaReplaceAndApply(t *testing.T) {
	holdMemoryLimit(t)
	ctx, cancel := context.WithCancel(context.Background())

	localPath := filepath.Join(t.TempDir(), "local.mmdb")
	writeSharedTreeMMDB(t, localPath)

	cfg := quietConfig(t)
	cfg.Groups = []model.Group{{Name: "ru", Target: model.TargetDirect, Countries: []string{"RU"}}}
	cfg.GeoIP.Databases = []model.GeoIPDatabase{{
		ID:      "local",
		Name:    "Local",
		File:    localPath,
		Enabled: true,
	}}
	path := writeSavedConfig(t, cfg)

	runner := &recoveryFirewall{jumps: make(map[[3]string]bool), chains: make(map[[2]string]bool)}
	d := newMemoryDaemon(t, path, runner)
	blocked := make(chan struct{}, 1)
	d.opt.OnStartupBlocked = func() { blocked <- struct{}{} }

	errC := make(chan error, 1)
	stop := sync.OnceFunc(func() { stopDaemon(t, cancel, errC) })
	t.Cleanup(stop)
	go func() { errC <- d.Run(ctx); close(errC) }()

	select {
	case <-blocked:
	case err := <-errC:
		require.FailNowf(t, "daemon exited instead of entering management-only recovery", "%v", err)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "management-only startup callback did not fire")
	}

	// Replacing the local file in place and calling Apply must reload GeoIP and activate interception.
	writeGeo(t, localPath, map[string]string{"10.2.0.0/24": "RU"})
	require.NoError(t, d.Apply(ctx, d.Config()), "Apply after replacing local GeoIP database failed")
	st := d.Status(ctx)
	require.True(t, st.Firewall, "interception did not activate after replacing local GeoIP database: %+v", st)
	require.NotEmpty(t, st.DNS, "interception did not activate after replacing local GeoIP database: %+v", st)
	require.True(t, st.GeoIP.Loaded, "interception did not activate after replacing local GeoIP database: %+v", st)
	require.Empty(t, st.GeoIP.Error, "interception did not activate after replacing local GeoIP database: %+v", st)
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "geoip-ru.json"))
	require.NoError(t, err, "recovered country rule set")
	require.Contains(t, string(raw), "10.2.0.0/24", "recovered country rule set missing expected prefix")
}

// writeCorruptTreeMMDB writes a minimal IPv4 MMDB that opens cleanly via Open
// but fails CheckTree with a non-budget traversal error (out-of-bounds record).
func writeCorruptTreeMMDB(t *testing.T, path string) {
	t.Helper()
	const count = 1
	var b bytes.Buffer
	writePtr := func(ptr uint32) {
		b.Write([]byte{byte(ptr >> 16), byte(ptr >> 8), byte(ptr)})
	}
	writePtr(10_000)     // left child points past end of data section
	writePtr(count + 16) // right child points to valid country record
	str := func(s string) { b.WriteByte(0x40 | byte(len(s))); b.WriteString(s) }
	u16 := func(v uint16) { b.Write([]byte{0xA2, byte(v >> 8), byte(v)}) }
	b.Write(make([]byte, 16))
	b.WriteByte(0xE1)
	str("country")
	b.WriteByte(0xE1)
	str("iso_code")
	str("RU")
	b.WriteString("\xAB\xCD\xEFMaxMind.com")
	b.WriteByte(0xE9)
	str("node_count")
	b.WriteByte(0xC4)
	b.Write(binary.BigEndian.AppendUint32(nil, count))
	str("record_size")
	u16(24)
	str("ip_version")
	u16(4)
	str("database_type")
	str("fixture")
	str("languages")
	b.Write([]byte{0x00, 0x04})
	str("binary_format_major_version")
	u16(2)
	str("binary_format_minor_version")
	u16(0)
	str("build_epoch")
	b.Write([]byte{0x08, 0x02})
	b.Write(binary.BigEndian.AppendUint64(nil, 1))
	str("description")
	b.WriteByte(0xE0)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, b.Bytes(), 0o600))
}

func TestColdStartCorruptTreeGeoIPStaysInactive(t *testing.T) {
	holdMemoryLimit(t)
	ctx, cancel := context.WithCancel(context.Background())

	localPath := filepath.Join(t.TempDir(), "corrupt.mmdb")
	writeCorruptTreeMMDB(t, localPath)

	cfg := quietConfig(t)
	cfg.Groups = []model.Group{{Name: "ru", Target: model.TargetDirect, Countries: []string{"RU"}}}
	cfg.GeoIP.Databases = []model.GeoIPDatabase{{
		ID:      "local",
		Name:    "Local",
		File:    localPath,
		Enabled: true,
	}}
	path := writeSavedConfig(t, cfg)

	runner := &recoveryFirewall{jumps: make(map[[3]string]bool), chains: make(map[[2]string]bool)}
	d := newMemoryDaemon(t, path, runner)
	blocked := make(chan struct{}, 1)
	d.opt.OnStartupBlocked = func() { blocked <- struct{}{} }
	d.opt.OnStartupActive = func() { assert.Fail(t, "active startup callback fired with corrupt GeoIP tree") }

	errC := make(chan error, 1)
	stop := sync.OnceFunc(func() { stopDaemon(t, cancel, errC) })
	t.Cleanup(stop)
	go func() { errC <- d.Run(ctx); close(errC) }()

	select {
	case <-blocked:
	case err := <-errC:
		require.FailNowf(t, "daemon exited instead of entering management-only recovery", "%v", err)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "management-only startup callback did not fire")
	}

	st := d.Status(ctx)
	require.False(t, st.Firewall, "interception must stay inactive for corrupt GeoIP tree: %+v", st)
	require.Empty(t, st.DNS, "interception must stay inactive for corrupt GeoIP tree: %+v", st)
	require.False(t, st.GeoIP.Loaded, "status must report ErrInvalidTree: %+v", st.GeoIP)
	require.Contains(t, st.GeoIP.Error, geoip.ErrInvalidTree.Error(), "status must report ErrInvalidTree: %+v", st.GeoIP)
	_, err := os.Stat(filepath.Join(d.opt.RuleSetDir, "geoip-ru.json"))
	require.ErrorIs(t, err, os.ErrNotExist, "placeholder country rule-set must not be published")
	require.Empty(t, runner.jumps, "firewall jumps must stay empty")
	// Automatic ticks while the local file is still invalid must not error or retry activation.
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := d.updateGeo(ctx, "", false)
		if errors.Is(err, geoip.ErrBusy) && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		require.NoError(t, err, "automatic tick with still-invalid local DB returned error")
		break
	}

	// Replacing the local file and applying activates interception cleanly.
	writeGeo(t, localPath, map[string]string{"10.3.0.0/24": "RU"})
	require.NoError(t, d.Apply(ctx, d.Config()), "Apply after replacing corrupt local DB failed")
	st = d.Status(ctx)
	require.True(t, st.Firewall, "interception did not activate after replacing corrupt DB: %+v", st)
	require.NotEmpty(t, st.DNS, "interception did not activate after replacing corrupt DB: %+v", st)
	require.True(t, st.GeoIP.Loaded, "interception did not activate after replacing corrupt DB: %+v", st)
	require.Empty(t, st.GeoIP.Error, "interception did not activate after replacing corrupt DB: %+v", st)
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "geoip-ru.json"))
	require.NoError(t, err, "recovered country rule set")
	require.Contains(t, string(raw), "10.3.0.0/24", "recovered country rule set missing expected prefix")
}

func TestColdStartGeoRecoveryRetriesPendingActivationWithoutRedownload(t *testing.T) {
	holdMemoryLimit(t)
	ctx, cancel := context.WithCancel(context.Background())

	goodPath := filepath.Join(t.TempDir(), "good.mmdb")
	writeGeo(t, goodPath, map[string]string{"10.4.0.0/24": "RU"})
	goodRaw, err := os.ReadFile(goodPath)
	require.NoError(t, err)

	var hits atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Write(goodRaw)
	}))
	defer srv.Close()

	cfg := quietConfig(t)
	cfg.Groups = []model.Group{{Name: "ru", Target: model.TargetDirect, Countries: []string{"RU"}}}
	cfg.GeoIP.Databases = []model.GeoIPDatabase{{
		ID:      "custom",
		Name:    "Custom",
		URL:     srv.URL + "/db.mmdb",
		Enabled: true,
	}}
	path := writeSavedConfig(t, cfg)

	var clockMu sync.Mutex
	now := time.Now()
	runner := &recoveryFirewall{fail: true, jumps: make(map[[3]string]bool), chains: make(map[[2]string]bool)}
	d := newMemoryDaemon(t, path, runner)
	d.geoStore.Client = srv.Client()
	d.geoStore.Now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	writeSharedTreeMMDB(t, d.geoStore.Path("custom"))

	blocked := make(chan struct{}, 1)
	d.opt.OnStartupBlocked = func() { blocked <- struct{}{} }

	errC := make(chan error, 1)
	stop := sync.OnceFunc(func() { stopDaemon(t, cancel, errC) })
	t.Cleanup(stop)
	go func() { errC <- d.Run(ctx); close(errC) }()

	select {
	case <-blocked:
	case err := <-errC:
		require.FailNowf(t, "daemon exited instead of entering management-only recovery", "%v", err)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "management-only startup callback did not fire")
	}

	// Wait for runGeoUpdates to download the valid DB and record the first transient activation failure.
	deadline := time.Now().Add(5 * time.Second)
	for {
		d.mu.Lock()
		validDB := d.geo.countryErr == nil && d.geo.categoryErr == nil
		failures := d.geo.activationFailures
		stillBlocked := d.apply.startupBlocked != nil
		d.mu.Unlock()
		if validDB && failures == 1 && stillBlocked {
			break
		}
		if time.Now().After(deadline) {
			require.FailNowf(t, "expected valid DB with 1 pending activation failure", "valid=%v failures=%d blocked=%v hits=%d", validDB, failures, stillBlocked, hits.Load())
		}
		time.Sleep(20 * time.Millisecond)
	}
	require.Equal(t, int64(1), hits.Load(), "expected 1 download before activation retry")

	// Clear the transient firewall failure. Before backoff elapses, an automatic pass must not retry yet.
	runner.fail = false
	runAutoPass := func() {
		t.Helper()
		wait := time.Now().Add(2 * time.Second)
		for {
			err := d.updateGeo(ctx, "", false)
			if errors.Is(err, geoip.ErrBusy) && time.Now().Before(wait) {
				time.Sleep(5 * time.Millisecond)
				continue
			}
			require.NoError(t, err, "automatic pass returned error")
			return
		}
	}
	runAutoPass()
	require.False(t, d.Status(ctx).Firewall, "activation retried before backoff elapsed")

	// Advance clock past backoff; pending activation must succeed without a second download.
	clockMu.Lock()
	now = now.Add(11 * time.Minute)
	clockMu.Unlock()
	runAutoPass()
	st := d.Status(ctx)
	require.True(t, st.Firewall, "pending activation did not succeed after backoff: %+v", st)
	require.NotEmpty(t, st.DNS, "pending activation did not succeed after backoff: %+v", st)
	require.True(t, st.GeoIP.Loaded, "pending activation did not succeed after backoff: %+v", st)
	require.Empty(t, st.GeoIP.Error, "pending activation did not succeed after backoff: %+v", st)
	require.Equal(t, int64(1), hits.Load(), "activation retry triggered an unnecessary second download")
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "geoip-ru.json"))
	require.NoError(t, err, "recovered country rule set")
	require.Contains(t, string(raw), "10.4.0.0/24", "recovered country rule set missing expected prefix")
}

func TestColdStartCountryRecoveryIgnoresUnusedInvalidCategoryDB(t *testing.T) {
	holdMemoryLimit(t)
	ctx, cancel := context.WithCancel(context.Background())

	goodCountryPath := filepath.Join(t.TempDir(), "good-country.mmdb")
	writeGeo(t, goodCountryPath, map[string]string{"10.5.0.0/24": "RU"})
	goodCountryRaw, err := os.ReadFile(goodCountryPath)
	require.NoError(t, err)

	// Local category DB stays invalid throughout the test, while the saved
	// configuration only has country rules (no category selectors).
	badCatPath := filepath.Join(t.TempDir(), "bad-cat.mmdb")
	writeSharedTreeMMDB(t, badCatPath)

	allowGood := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-allowGood:
		case <-r.Context().Done():
			return
		}
		w.Write(goodCountryRaw)
	}))
	defer srv.Close()

	cfg := quietConfig(t)
	cfg.Groups = []model.Group{{Name: "ru", Target: model.TargetDirect, Countries: []string{"RU"}}}
	cfg.GeoIP.Databases = []model.GeoIPDatabase{
		{ID: "country-db", Name: "Country", URL: srv.URL + "/country.mmdb", Enabled: true},
		{ID: "unused-cat", Name: "Unused Category", Kind: model.GeoIPKindCategory, File: badCatPath, Enabled: true},
	}
	path := writeSavedConfig(t, cfg)

	runner := &recoveryFirewall{jumps: make(map[[3]string]bool), chains: make(map[[2]string]bool)}
	d := newMemoryDaemon(t, path, runner)
	d.geoStore.Client = srv.Client()
	writeSharedTreeMMDB(t, d.geoStore.Path("country-db"))

	blocked := make(chan struct{}, 1)
	d.opt.OnStartupBlocked = func() { blocked <- struct{}{} }

	errC := make(chan error, 1)
	stop := sync.OnceFunc(func() { stopDaemon(t, cancel, errC) })
	t.Cleanup(stop)
	go func() { errC <- d.Run(ctx); close(errC) }()

	select {
	case <-blocked:
	case err := <-errC:
		require.FailNowf(t, "daemon exited instead of entering management-only recovery", "%v", err)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "management-only startup callback did not fire")
	}

	// Repair only the country database; the unused invalid category database must not block recovery.
	close(allowGood)

	deadline := time.Now().Add(5 * time.Second)
	for {
		st := d.Status(ctx)
		if st.Firewall && st.DNS != "" && st.GeoIP.Loaded {
			break
		}
		if time.Now().After(deadline) {
			require.FailNowf(t, "country recovery stayed blocked by unused invalid category DB", "%+v", st)
		}
		time.Sleep(20 * time.Millisecond)
	}
	d.mu.Lock()
	catErr := d.geo.categoryErr
	d.mu.Unlock()
	require.ErrorIs(t, catErr, geoip.ErrInvalidTree, "expected unused category DB to remain flagged invalid")
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "geoip-ru.json"))
	require.NoError(t, err, "recovered country rule set")
	require.Contains(t, string(raw), "10.5.0.0/24", "recovered country rule set missing expected prefix")
}
