package daemon

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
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

func TestGeoLegacyAdoptionBoundaries(t *testing.T) {
	const url = "https://geo.example.invalid/database.mmdb"
	first := model.GeoIPDatabase{ID: "first", URL: url, Enabled: true}
	next := model.GeoIPDatabase{ID: "next", URL: url, Enabled: true}
	for _, tc := range []struct {
		name        string
		ineligible  bool
		referenced  bool
		occupied    bool
		readOnly    bool
		invalid     bool
		wantMove    bool
		wantLevel   string
		wantMessage string
	}{
		{
			name: "first_eligible", ineligible: true, wantMove: true,
			wantLevel: "INFO", wantMessage: "IP database migrated",
		},
		{name: "disabled_local_reference", referenced: true},
		{name: "occupied_first_destination", occupied: true},
		{
			name: "rename_failure", readOnly: true,
			wantLevel: "WARN", wantMessage: "IP database migration failed",
		},
		{name: "invalid_legacy", invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "geo")
			require.NoError(t, os.Mkdir(dir, 0o700))
			legacy := filepath.Join(dir, "country.mmdb")
			if tc.invalid {
				require.NoError(t, os.WriteFile(legacy, []byte("not an MMDB"), 0o600))
			} else {
				require.NoError(t, geoiptest.WriteTestDB(legacy, map[string]string{"192.0.2.0/24": "FI"}))
				require.NoError(t, os.Chmod(legacy, 0o600))
			}
			legacyBytes, err := os.ReadFile(legacy)
			require.NoError(t, err)
			dbs := []model.GeoIPDatabase{first, next}
			if tc.ineligible {
				dbs = append([]model.GeoIPDatabase{
					{ID: "disabled", URL: url},
					{ID: "category", URL: url, Kind: model.GeoIPKindCategory, Enabled: true},
					{ID: "local", File: filepath.Join(dir, "other.mmdb"), Enabled: true},
				}, dbs...)
			}
			if tc.referenced {
				// The stored path is deliberately not clean, and the reference
				// appears after both candidates even though it is disabled.
				dbs = append(dbs, model.GeoIPDatabase{ID: "reference", File: dir + "/./country.mmdb"})
			}
			want := map[string][]byte{"country.mmdb": legacyBytes}
			if tc.occupied {
				existing := []byte("existing download")
				require.NoError(t, os.WriteFile(filepath.Join(dir, "first.mmdb"), existing, 0o600))
				want["first.mmdb"] = existing
			}
			if tc.readOnly {
				t.Cleanup(func() {
					assert.NoError(t, os.Chmod(dir, 0o700))
				})
				require.NoError(t, os.Chmod(dir, 0o500))
				err := os.WriteFile(filepath.Join(dir, "permission-probe"), nil, 0o600)
				if err == nil {
					t.Skip("process can write to the read-only fixture directory")
				}
				require.ErrorIs(t, err, fs.ErrPermission, "read-only fixture")
			}
			if tc.wantMove {
				delete(want, "country.mmdb")
				want["first.mmdb"] = legacyBytes
			}

			var logs bytes.Buffer
			d := &Daemon{geoRuntime: geoRuntime{geoStore: &geoip.Store{Dir: dir}}, log: slog.New(slog.NewJSONHandler(&logs, nil))}
			d.adoptLegacyGeo(&model.Config{GeoIP: model.GeoIP{Databases: dbs}})

			files, err := os.ReadDir(dir)
			require.NoError(t, err)
			assert.Len(t, files, len(want), "files: %v", files)
			for _, file := range files {
				expected, ok := want[file.Name()]
				if !assert.True(t, ok && file.Type().IsRegular(), "unexpected entry %s", file.Name()) {
					continue
				}
				got, err := os.ReadFile(filepath.Join(dir, file.Name()))
				assert.NoError(t, err, "%s unreadable", file.Name())
				assert.Equal(t, expected, got, "%s contents changed", file.Name())
			}
			if tc.wantLevel == "" {
				assert.Zero(t, logs.Len(), "unexpected migration log: %s", &logs)
				return
			}
			var record struct {
				Level string
				Msg   string
				ID    string
				Err   string
			}
			require.NoError(t, json.Unmarshal(logs.Bytes(), &record), "want one migration log, got %q", &logs)
			assert.Equal(t, tc.wantLevel, record.Level, "wrong migration log: %+v", record)
			assert.Equal(t, tc.wantMessage, record.Msg, "wrong migration log: %+v", record)
			assert.Equal(t, "first", record.ID, "wrong migration log: %+v", record)
			assert.Equal(t, tc.readOnly, record.Err != "", "wrong migration log: %+v", record)
		})
	}
}

func TestGeoLookupOfflineRegression(t *testing.T) {
	dir := t.TempDir()
	fixture := func(id, prefix, code string) string {
		t.Helper()
		path := filepath.Join(dir, id+".mmdb")
		require.NoError(t, os.WriteFile(path, nil, 0o600))
		require.NoError(t, geoiptest.WriteTestDB(path, map[string]string{prefix: code}))
		return path
	}
	member := func(id, prefix, code string) geoip.Member {
		t.Helper()
		db, err := geoip.Open(fixture(id, prefix, code))
		require.NoError(t, err)
		t.Cleanup(func() {
			assert.NoError(t, db.Close())
		})
		return geoip.Member{ID: id, DB: db}
	}
	const here = "192.0.2.0/24"
	offline := fixture("off", here, "US")
	absent := filepath.Join(dir, "absent.mmdb")
	localMissing := filepath.Join(dir, "local-missing.mmdb")
	cfg := &model.Config{GeoIP: model.GeoIP{Databases: []model.GeoIPDatabase{
		{ID: "download", URL: "https://geo.invalid/test.mmdb", File: absent, Enabled: true},
		{ID: "cat-z", Kind: model.GeoIPKindCategory, File: absent, Enabled: true},
		{ID: "no-record", File: absent, Enabled: true},
		{ID: "first", Name: "Priority", File: absent, Enabled: true},
		{ID: "cat-dup", Kind: model.GeoIPKindCategory, File: absent, Enabled: true},
		{ID: "second", File: absent, Enabled: true},
		{ID: "cat-a", Kind: model.GeoIPKindCategory, File: absent, Enabled: true},
		{ID: "off", File: offline},
		{ID: "no-file", File: localMissing},
	}}}
	d := &Daemon{
		cfg: cfg,
		geoRuntime: geoRuntime{
			geo: geoState{
				set: geoip.NewSet(
					member("second", here, "DE"),
					member("first", here, "FI"),
					member("no-record", "198.51.100.0/24", "SE"),
				),
				cats: geoip.NewSet(
					member("cat-a", here, "A-LABEL"),
					member("cat-dup", here, "Z-LABEL"),
					member("cat-z", here, "Z-LABEL"),
				),
			},
		},
	}
	ip := netip.MustParseAddr("::ffff:192.0.2.12")
	const normalized = "192.0.2.12"
	empty := GeoLookup{IP: normalized, Results: []GeoLookupResult{}}
	all := GeoLookup{IP: normalized, Country: "FI", Database: "first",
		Categories: []string{"Z-LABEL", "A-LABEL"}, Results: []GeoLookupResult{
			{ID: "download", Name: "download", Enabled: true, Kind: "country", Error: "database not downloaded yet"},
			{ID: "cat-z", Name: "cat-z", Enabled: true, Kind: "category", Country: "Z-LABEL"},
			{ID: "no-record", Name: "no-record", Enabled: true, Kind: "country"},
			{ID: "first", Name: "Priority", Enabled: true, Kind: "country", Country: "FI"},
			{ID: "cat-dup", Name: "cat-dup", Enabled: true, Kind: "category", Country: "Z-LABEL"},
			{ID: "second", Name: "second", Enabled: true, Kind: "country", Country: "DE"},
			{ID: "cat-a", Name: "cat-a", Enabled: true, Kind: "category", Country: "A-LABEL"},
		}}
	check := func(t *testing.T, d *Daemon, id string, want GeoLookup, wantErr string) GeoLookup {
		t.Helper()
		got, err := d.LookupGeo(ip, id)
		if wantErr == "" {
			require.NoError(t, err, "LookupGeo(%q)", id)
		} else {
			require.EqualError(t, err, wantErr, "LookupGeo(%q)", id)
		}
		require.Equal(t, want, got, "LookupGeo(%q)", id)
		return got
	}
	t.Run("all enabled in config order", func(t *testing.T) {
		first := check(t, d, "", all, "")
		first.Results[0].Error = "edited by caller"
		first.Categories[0] = "edited by caller"
		check(t, d, "", all, "")
	})
	t.Run("select disabled file without publishing it", func(t *testing.T) {
		check(t, d, "off", GeoLookup{IP: normalized, Country: "US", Database: "off", Results: []GeoLookupResult{
			{ID: "off", Name: "off", Kind: "country", Country: "US"},
		}}, "")
		check(t, d, "", all, "")
	})
	t.Run("select category without producing a country", func(t *testing.T) {
		check(t, d, "cat-a", GeoLookup{IP: normalized, Categories: []string{"A-LABEL"}, Results: []GeoLookupResult{
			{ID: "cat-a", Name: "cat-a", Enabled: true, Kind: "category", Country: "A-LABEL"},
		}}, "")
	})
	t.Run("local open failure is a result not a selection error", func(t *testing.T) {
		got, err := d.LookupGeo(ip, "no-file")
		require.NoError(t, err, "LookupGeo local failure")
		require.Len(t, got.Results, 1, "LookupGeo local failure = %+v", got)
		detail := got.Results[0].Error
		want := GeoLookup{IP: normalized, Results: []GeoLookupResult{{ID: "no-file", Name: "no-file", Kind: "country", Error: detail}}}
		assert.True(t, strings.HasPrefix(detail, "database failed to open: "), "LookupGeo local failure = %+v; want a local open diagnostic for no-file", got)
		assert.Contains(t, detail, localMissing, "LookupGeo local failure = %+v", got)
		assert.Equal(t, want, got)
	})
	t.Run("unknown versus not loaded", func(t *testing.T) {
		check(t, d, "unknown", empty, `unknown database "unknown"`)
		check(t, &Daemon{cfg: &model.Config{}}, "", empty, "")
		check(t, &Daemon{}, "unknown", empty, "configuration not loaded")
	})
	t.Run("lookups see whole snapshots during publication", func(t *testing.T) {
		start := make(chan struct{})
		var workers sync.WaitGroup
		unloaded := &model.Config{}
		workers.Go(func() {
			<-start
			for i := range 64 {
				d.mu.Lock()
				if i%2 == 0 {
					d.cfg = unloaded
				} else {
					d.cfg = cfg
				}
				d.mu.Unlock()
			}
		})
		workers.Go(func() {
			<-start
			for range 64 {
				got, err := d.LookupGeo(ip, "")
				if !assert.NoError(t, err, "LookupGeo returned a partial snapshot: (%+v, %v)", got, err) ||
					!assert.True(t, reflect.DeepEqual(got, all) || reflect.DeepEqual(got, empty), "LookupGeo returned a partial snapshot: (%+v, %v)", got, err) {
					return
				}
			}
		})
		close(start)
		workers.Wait()
	})
}

func TestGeoRecoveryReadinessRegression(t *testing.T) {
	country := model.Group{Countries: []string{"FI"}}
	category := model.Group{Categories: []string{"A-LABEL"}}
	both := model.Group{Countries: []string{"FI"}, Categories: []string{"A-LABEL"}}
	failedTree := errors.New("synthetic tree validation failure")
	groups := func(gs ...model.Group) *model.Config { return &model.Config{Groups: gs} }
	for _, tc := range []struct {
		name        string
		cfg         *model.Config
		countryErr  error
		categoryErr error
		want        bool
	}{
		{"unloaded", nil, nil, nil, false},
		{"no requirements", groups(), failedTree, failedTree, true},
		{"non geo group", groups(model.Group{Entries: []string{"example.test"}}), failedTree, failedTree, true},
		{"disabled parent", groups(model.Group{Disabled: true, Countries: []string{"FI"}, Categories: []string{"A-LABEL"}}), failedTree, failedTree, true},
		{"disabled children", groups(model.Group{
			Countries: []string{"FI"}, Categories: []string{"A-LABEL"},
			DisabledCountries: []string{" fi "}, DisabledCategories: []string{" a-label "},
		}), failedTree, failedTree, true},
		{"healthy country only", groups(country), nil, failedTree, true},
		{"healthy category only", groups(category), failedTree, nil, true},
		{"both healthy", groups(both), nil, nil, true},
		{"country error in mixed group", groups(both), failedTree, nil, false},
		{"category error in mixed group", groups(both), nil, failedTree, false},
		{"later country required", groups(category, country), failedTree, nil, false},
		{"later category required", groups(country, category), nil, failedTree, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &Daemon{geoRuntime: geoRuntime{geo: geoState{countryErr: tc.countryErr, categoryErr: tc.categoryErr}}}
			d.mu.Lock()
			defer d.mu.Unlock()
			assert.Equal(t, tc.want, d.geoRecoveryReadyLocked(tc.cfg), "geo recovery readiness")
		})
	}
}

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

func TestReloadGeoKeepsFirstInvalidTreePerKind(t *testing.T) {
	dir := t.TempDir()
	shared, malformed, good := filepath.Join(dir, "shared.mmdb"), filepath.Join(dir, "malformed.mmdb"), filepath.Join(dir, "good.mmdb")
	writeSharedTreeMMDB(t, shared)
	raw, err := os.ReadFile(shared)
	require.NoError(t, err)
	// Reuse the synthetic metadata and data from the shared-tree fixture.
	// Change only the root's left pointer to 10000 (a 24-bit record offset
	// past all data), as in geoip's malformed-traversal fixture.
	copy(raw[:3], []byte{0, 0x27, 0x10})
	require.NoError(t, os.WriteFile(malformed, raw, 0o600))
	writeGeo(t, good, map[string]string{"192.0.2.0/24": "FI"})

	checkFixture := func(path string, sharedTree bool) string {
		t.Helper()
		db, err := geoip.Open(path)
		require.NoError(t, err, "fixture must open before tree validation")
		defer db.Close()
		err = db.CheckTree(t.Context())
		require.ErrorIs(t, err, geoip.ErrInvalidTree, "%s tree error", filepath.Base(path))
		if sharedTree {
			require.ErrorIs(t, err, geoip.ErrTooManyNetworks, "%s tree error", filepath.Base(path))
		} else {
			require.NotErrorIs(t, err, geoip.ErrTooManyNetworks, "%s tree error", filepath.Base(path))
		}
		return err.Error()
	}
	sharedError := checkFixture(shared, true)
	malformedError := checkFixture(malformed, false)
	require.NotEqual(t, sharedError, malformedError, "invalid trees must expose distinguishable diagnostics")
	t.Logf("synthetic tree errors: shared=%q malformed=%q", sharedError, malformedError)
	cat := model.GeoIPKindCategory
	dbs := []model.GeoIPDatabase{
		{ID: "disabled", File: malformed},
		{ID: "country-shared", File: shared, Enabled: true},
		{ID: "category-malformed", File: malformed, Kind: cat, Enabled: true},
		{ID: "missing", File: filepath.Join(dir, "missing.mmdb"), Enabled: true},
		{ID: "country-malformed", File: malformed, Enabled: true},
		{ID: "category-shared", File: shared, Kind: cat, Enabled: true},
		{ID: "country-good", File: good, Enabled: true},
		{ID: "category-good", File: good, Kind: cat, Enabled: true},
	}
	wantInvalid := map[string]bool{"country-shared": true, "country-malformed": true, "category-shared": true, "category-malformed": true}
	d := &Daemon{log: slog.New(slog.DiscardHandler)}
	t.Cleanup(func() { d.geo.set.Close(); d.geo.cats.Close() })
	for _, tt := range []struct {
		name                string
		reverse             bool
		countryErr, catsErr string
	}{
		{"mixed", false, sharedError, malformedError},
		{"reversed", true, malformedError, sharedError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			order := slices.Clone(dbs)
			if tt.reverse {
				slices.Reverse(order)
			}
			d.mu.Lock()
			d.reloadGeoLocked(&model.Config{GeoIP: model.GeoIP{Databases: order}})
			d.mu.Unlock()
			checkFirst := func(kind string, got error, want string) {
				t.Helper()
				assert.ErrorIs(t, got, geoip.ErrInvalidTree, "%s first tree error", kind)
				assert.EqualError(t, got, want, "%s first tree error", kind)
			}
			checkFirst("country", d.geo.countryErr, tt.countryErr)
			checkFirst("category", d.geo.categoryErr, tt.catsErr)
			assert.Equal(t, wantInvalid, d.geo.invalid, "invalid databases")
			assert.Len(t, d.geo.errs, 5, "expected exactly four tree errors and one open error: %v", d.geo.errs)
			assert.True(t, strings.HasPrefix(d.geo.errs["missing"], "database failed to open: "), "missing error: %v", d.geo.errs)
			for _, id := range []string{"country-shared", "country-malformed", "category-shared", "category-malformed"} {
				want := malformedError
				if strings.HasSuffix(id, "-shared") {
					want = sharedError
				}
				assert.Equal(t, "database failed validation: "+want, d.geo.errs[id], "%s diagnostic", id)
			}
			if got := d.geo.set.Members(); assert.Len(t, got, 1, "loaded country databases = %v; want only country-good", got) {
				assert.Equal(t, "country-good", got[0].ID)
			}
			if got := d.geo.cats.Members(); assert.Len(t, got, 1, "loaded category databases = %v; want only category-good", got) {
				assert.Equal(t, "category-good", got[0].ID)
			}
		})
	}
}

func TestGeoReloadRetiresBothOwnedSetsAfterLocalOpenFailure(t *testing.T) {
	dir := t.TempDir()
	const subnet = "192.0.2.0/24"
	addr := netip.MustParseAddr("192.0.2.1")
	fixture := func(id, filename, kind, value string) model.GeoIPDatabase {
		t.Helper()
		path := filepath.Join(dir, filename)
		writeGeoPublicationFixture(t, path, map[string]string{subnet: value})
		return model.GeoIPDatabase{ID: id, File: path, Kind: kind, Enabled: true}
	}
	country := fixture("country-fixture", "older-country.mmdb", "", "US")
	category := fixture("category-fixture", "older-category.mmdb", model.GeoIPKindCategory, "ALPHA")
	d := geoPublicationSnapshotDaemon(t, country, category)
	reload := func(cfg *model.Config) (*geoip.Set, *geoip.Set) {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.cfg = cfg
		d.reloadGeoLocked(cfg)
		return d.geo.set, d.geo.cats
	}
	checkLookup := func(wantCountry, wantCategory string) {
		t.Helper()
		got, err := d.LookupGeo(addr, "")
		require.NoError(t, err, "lookup")
		require.Equal(t, wantCountry, got.Country)
		require.Equal(t, country.ID, got.Database)
		require.Equal(t, []string{wantCategory}, got.Categories)
	}

	oldCountries, oldCategories := reload(d.cfg)
	t.Cleanup(oldCountries.Close)
	t.Cleanup(oldCategories.Close)
	checkLookup("US", "ALPHA")

	missing := model.GeoIPDatabase{ID: "missing-local", File: filepath.Join(dir, "absent.mmdb"), Enabled: true}
	reload(&model.Config{GeoIP: model.GeoIP{Databases: []model.GeoIPDatabase{
		missing,
		fixture(country.ID, "newer-country.mmdb", "", "FI"),
		fixture(category.ID, "newer-category.mmdb", model.GeoIPKindCategory, "BRAVO"),
	}}})
	require.Zero(t, oldCountries.Len(), "reload left members in the previous country set")
	require.Zero(t, oldCategories.Len(), "reload left members in the previous category set")
	checkLookup("FI", "BRAVO")

	rows := d.GeoDatabases()
	require.Len(t, rows, 3, "want first local failure followed by both loaded replacements, got %+v", rows)
	require.Equal(t, missing.ID, rows[0].ID)
	require.False(t, rows[0].Loaded)
	require.False(t, rows[0].Present)
	require.True(t, strings.HasPrefix(rows[0].Error, "database failed to open: "), "rows[0].Error = %q", rows[0].Error)
	require.Contains(t, rows[0].Error, "absent.mmdb")
	require.Equal(t, country.ID, rows[1].ID)
	require.True(t, rows[1].Loaded)
	require.Empty(t, rows[1].Error)
	require.Equal(t, category.ID, rows[2].ID)
	require.True(t, rows[2].Loaded)
	require.Empty(t, rows[2].Error)
}
