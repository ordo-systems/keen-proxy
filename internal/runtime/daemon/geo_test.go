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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip/geoiptest"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func writeGeo(t *testing.T, path string, nets map[string]string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := geoiptest.WriteTestDB(path, nets); err != nil {
		t.Fatal(err)
	}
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
	if err != nil || res.Country != "FI" || res.Database != "local" || len(res.Results) != 2 || res.Results[0].Country != "" {
		t.Fatalf("all enabled: %+v %v", res, err)
	}
	if res, _ := d.LookupGeo(netip.MustParseAddr("10.0.0.1"), ""); res.Country != "RU" || res.Database != "dbip" {
		t.Fatalf("priority: %+v", res)
	}
	if res, _ := d.LookupGeo(netip.MustParseAddr("10.0.1.1"), "remote"); !strings.Contains(res.Results[0].Error, "not downloaded") {
		t.Fatalf("before download: %+v", res)
	}
	p, err := d.geo.set.Prefixes([]string{"FI"})
	if err != nil || len(p["FI"]) != 2 || p["FI"][0].String() != "10.0.1.0/24" || p["FI"][1].String() != "10.0.2.0/23" {
		t.Fatalf("country sets: %v %v", p, err)
	}

	// Automatic checks skip disabled databases.
	if err := d.updateGeo(context.Background(), "", false); err != nil || hits != 0 {
		t.Fatalf("automatic: hits=%d err=%v", hits, err)
	}
	if err := d.UpdateGeo(context.Background(), "remote"); err != nil || hits != 1 {
		t.Fatalf("manual download: hits=%d err=%v", hits, err)
	}
	if res, _ := d.LookupGeo(netip.MustParseAddr("10.0.1.1"), "remote"); res.Country != "DE" || res.Results[0].Enabled {
		t.Fatalf("disabled database: %+v", res)
	}
	if d.geo.set.Len() != 2 {
		t.Fatalf("disabled database must not affect routing")
	}
	infos := d.GeoDatabases()
	if len(infos) != 3 || !infos[2].Present || infos[2].Loaded || !infos[2].Next.IsZero() || infos[1].Name != "Local" || !infos[1].Local {
		t.Fatalf("state: %+v", infos)
	}
	if err := d.UpdateGeo(context.Background(), "nope"); err == nil {
		t.Fatal("unknown database")
	}
	if _, err := d.LookupGeo(netip.MustParseAddr("10.0.1.1"), "nope"); err == nil {
		t.Fatal("unknown database in lookup")
	}

	// Removing a custom database deletes its download on the next check.
	d.mu.Lock()
	d.cfg = &model.Config{GeoIP: model.GeoIP{Databases: cfg.GeoIP.Databases[:2]}}
	d.mu.Unlock()
	d.updateGeo(context.Background(), "", false)
	if _, err := os.Stat(d.geoStore.Path("remote")); err == nil {
		t.Fatal("file of removed database remains")
	}
	if _, err := os.Stat(d.geoStore.Path("dbip")); err != nil {
		t.Fatal("built-in database file was removed")
	}
	info := d.geoInfoLocked()
	if !info.Loaded || info.Active != 2 || len(info.Attributions) != 1 {
		t.Fatalf("summary: %+v", info)
	}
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
	if cc, id := d.geo.set.Country(netip.MustParseAddr("10.0.1.1")); cc != "RU" || id != "local" {
		t.Fatalf("country: %s %s", cc, id)
	}
	os.MkdirAll(d.opt.RuleSetDir, 0o755)
	if err := d.writeCategorySetsLocked([]string{"RU-BLOCKED"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "geocat-ru-blocked.json"))
	if err != nil || !strings.Contains(string(raw), "10.0.1.0/24") || !strings.Contains(string(raw), "10.0.2.0/24") {
		t.Fatalf("category set: %s %v", raw, err)
	}
	d.mu.Unlock()
	res, err := d.LookupGeo(netip.MustParseAddr("10.0.1.1"), "")
	d.mu.Lock()
	if err != nil || res.Country != "RU" || res.Database != "local" || strings.Join(res.Categories, ",") != "RU-BLOCKED,TELEGRAM" || res.Results[0].Kind != "category" {
		t.Fatalf("lookup: %+v %v", res, err)
	}
	if info := d.geoInfoLocked(); info.Active != 1 || info.Categories != 2 {
		t.Fatalf("summary: %+v", info)
	}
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
	if cc, id := d.geo.set.Country(netip.MustParseAddr("10.1.1.1")); cc != "RU" || id != "dbip" {
		t.Fatalf("adopted database: %q %q", cc, id)
	}
	if _, err := os.Stat(legacy); err == nil {
		t.Fatal("legacy file remains")
	}

	// A local entry points at a file downloaded under a removed ID.
	writeGeo(t, d.geoStore.Path("old"), map[string]string{"10.0.0.0/8": "FI"})
	os.WriteFile(filepath.Join(d.geoStore.Dir, "old.json"), []byte("{}"), 0o600)
	d.pruneGeo([]model.GeoIPDatabase{{ID: "mine", File: d.geoStore.Path("old"), Enabled: true}})
	if _, err := os.Stat(d.geoStore.Path("old")); err != nil {
		t.Fatal("referenced managed file was pruned")
	}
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
	if err != nil {
		t.Fatal(err)
	}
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
	if err == nil || !strings.Contains(err.Error(), "routing rule sets") {
		t.Fatalf("want rule-set error, got %v", err)
	}
	if cc, id := d.geo.set.Country(netip.MustParseAddr("10.1.1.1")); cc != "DE" || id != "remote" {
		t.Fatalf("database enabled during download is not loaded: %q %q", cc, id)
	}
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
	if _, err := os.Stat(legacy); err != nil {
		t.Fatal("legacy file used by a local database was moved")
	}
	if _, err := os.Stat(d.geoStore.Path("dbip")); err == nil {
		t.Fatal("legacy file was adopted by dbip")
	}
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
	if err != nil {
		t.Fatal(err)
	}
	cfg.GeoIP.Databases = []model.GeoIPDatabase{{ID: "remote", URL: srv.URL + "/r.mmdb", Enabled: true}}
	d.mu.Lock()
	d.cfg = cfg
	d.mu.Unlock()
	// A directory in place of the state file makes saving it fail.
	os.MkdirAll(filepath.Join(d.geoStore.Dir, "remote.json"), 0o755)

	if err := d.UpdateGeo(context.Background(), "remote"); err == nil {
		t.Fatal("want state save error")
	}
	if cc, id := d.geo.set.Country(netip.MustParseAddr("10.1.1.1")); cc != "DE" || id != "remote" {
		t.Fatalf("installed database is not loaded: %q %q", cc, id)
	}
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
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestColdStartInvalidGeoIPRecoversViaAutoUpdate(t *testing.T) {
	holdMemoryLimit(t)
	ctx, cancel := context.WithCancel(context.Background())

	goodPath := filepath.Join(t.TempDir(), "good.mmdb")
	writeGeo(t, goodPath, map[string]string{"10.0.0.0/24": "RU"})
	goodRaw, err := os.ReadFile(goodPath)
	if err != nil {
		t.Fatal(err)
	}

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
	if err := os.WriteFile(filepath.Join(d.geoStore.Dir, "custom.json"), freshState, 0o600); err != nil {
		t.Fatal(err)
	}

	blocked := make(chan struct{}, 1)
	d.opt.OnStartupBlocked = func() { blocked <- struct{}{} }
	d.opt.OnStartupActive = func() { t.Error("active startup callback fired with invalid GeoIP database") }

	errC := make(chan error, 1)
	stop := sync.OnceFunc(func() { stopDaemon(t, cancel, errC) })
	t.Cleanup(stop)
	go func() { errC <- d.Run(ctx); close(errC) }()

	select {
	case <-blocked:
	case err := <-errC:
		t.Fatalf("daemon exited instead of entering management-only recovery: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("management-only startup callback did not fire")
	}

	// Management is available while interception remains inactive.
	status := d.Status(ctx)
	if status.Firewall || status.DNS != "" {
		t.Fatalf("interception must stay inactive during GeoIP recovery: %+v", status)
	}
	if status.GeoIP.Loaded || !strings.Contains(status.GeoIP.Error, geoip.ErrTooManyNetworks.Error()) {
		t.Fatalf("status must report GeoIP validation error: %+v", status.GeoIP)
	}
	if _, _, running := d.eng.Outbound(model.TargetDirect); running {
		t.Fatal("engine must not run during management-only GeoIP recovery")
	}
	if len(runner.jumps) != 0 {
		t.Fatalf("firewall jumps must stay empty during recovery: %v", runner.jumps)
	}
	dbs := d.GeoDatabases()
	if len(dbs) == 0 || dbs[0].ID != "custom" || dbs[0].Loaded || !dbs[0].Present || !strings.Contains(dbs[0].Error, geoip.ErrTooManyNetworks.Error()) {
		t.Fatalf("GeoDatabases must expose invalid stored DB: %+v", dbs)
	}
	if got := lastAudit(t, d, "Start keenProxy without interception"); !strings.Contains(got, geoip.ErrTooManyNetworks.Error()) {
		t.Fatalf("startup audit missing validation reason: %q", got)
	}

	// Unblock automatic recovery update in runGeoUpdates.
	close(allowGood)

	deadline := time.Now().Add(5 * time.Second)
	for {
		st := d.Status(ctx)
		if st.Firewall && st.DNS != "" && st.GeoIP.Loaded && st.GeoIP.Error == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("automatic GeoIP recovery did not activate interception: %+v", st)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if cond := <-sawConditional; cond {
		t.Fatal("recovery download sent If-None-Match for an invalid stored database")
	}
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "geoip-ru.json"))
	if err != nil || !strings.Contains(string(raw), "10.0.0.0/24") {
		t.Fatalf("recovered country rule set missing expected prefix: %s %v", raw, err)
	}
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
		t.Fatalf("daemon exited instead of entering management-only recovery: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("management-only startup callback did not fire")
	}

	// Replacing the local file in place and calling Apply must reload GeoIP and activate interception.
	writeGeo(t, localPath, map[string]string{"10.2.0.0/24": "RU"})
	if err := d.Apply(ctx, d.Config()); err != nil {
		t.Fatalf("Apply after replacing local GeoIP database failed: %v", err)
	}
	st := d.Status(ctx)
	if !st.Firewall || st.DNS == "" || !st.GeoIP.Loaded || st.GeoIP.Error != "" {
		t.Fatalf("interception did not activate after replacing local GeoIP database: %+v", st)
	}
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "geoip-ru.json"))
	if err != nil || !strings.Contains(string(raw), "10.2.0.0/24") {
		t.Fatalf("recovered country rule set missing expected prefix: %s %v", raw, err)
	}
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
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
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
	d.opt.OnStartupActive = func() { t.Error("active startup callback fired with corrupt GeoIP tree") }

	errC := make(chan error, 1)
	stop := sync.OnceFunc(func() { stopDaemon(t, cancel, errC) })
	t.Cleanup(stop)
	go func() { errC <- d.Run(ctx); close(errC) }()

	select {
	case <-blocked:
	case err := <-errC:
		t.Fatalf("daemon exited instead of entering management-only recovery: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("management-only startup callback did not fire")
	}

	st := d.Status(ctx)
	if st.Firewall || st.DNS != "" {
		t.Fatalf("interception must stay inactive for corrupt GeoIP tree: %+v", st)
	}
	if st.GeoIP.Loaded || !strings.Contains(st.GeoIP.Error, geoip.ErrInvalidTree.Error()) {
		t.Fatalf("status must report ErrInvalidTree: %+v", st.GeoIP)
	}
	if _, err := os.Stat(filepath.Join(d.opt.RuleSetDir, "geoip-ru.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("placeholder country rule-set must not be published: %v", err)
	}
	if len(runner.jumps) != 0 {
		t.Fatalf("firewall jumps must stay empty: %v", runner.jumps)
	}
	// Automatic ticks while the local file is still invalid must not error or retry activation.
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := d.updateGeo(ctx, "", false)
		if errors.Is(err, geoip.ErrBusy) && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if err != nil {
			t.Fatalf("automatic tick with still-invalid local DB returned error: %v", err)
		}
		break
	}

	// Replacing the local file and applying activates interception cleanly.
	writeGeo(t, localPath, map[string]string{"10.3.0.0/24": "RU"})
	if err := d.Apply(ctx, d.Config()); err != nil {
		t.Fatalf("Apply after replacing corrupt local DB failed: %v", err)
	}
	st = d.Status(ctx)
	if !st.Firewall || st.DNS == "" || !st.GeoIP.Loaded || st.GeoIP.Error != "" {
		t.Fatalf("interception did not activate after replacing corrupt DB: %+v", st)
	}
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "geoip-ru.json"))
	if err != nil || !strings.Contains(string(raw), "10.3.0.0/24") {
		t.Fatalf("recovered country rule set missing expected prefix: %s %v", raw, err)
	}
}

func TestColdStartGeoRecoveryRetriesPendingActivationWithoutRedownload(t *testing.T) {
	holdMemoryLimit(t)
	ctx, cancel := context.WithCancel(context.Background())

	goodPath := filepath.Join(t.TempDir(), "good.mmdb")
	writeGeo(t, goodPath, map[string]string{"10.4.0.0/24": "RU"})
	goodRaw, err := os.ReadFile(goodPath)
	if err != nil {
		t.Fatal(err)
	}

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
		t.Fatalf("daemon exited instead of entering management-only recovery: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("management-only startup callback did not fire")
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
			t.Fatalf("expected valid DB with 1 pending activation failure: valid=%v failures=%d blocked=%v hits=%d", validDB, failures, stillBlocked, hits.Load())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected 1 download before activation retry, got %d", got)
	}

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
			if err != nil {
				t.Fatalf("automatic pass returned error: %v", err)
			}
			return
		}
	}
	runAutoPass()
	if st := d.Status(ctx); st.Firewall {
		t.Fatal("activation retried before backoff elapsed")
	}

	// Advance clock past backoff; pending activation must succeed without a second download.
	clockMu.Lock()
	now = now.Add(11 * time.Minute)
	clockMu.Unlock()
	runAutoPass()
	st := d.Status(ctx)
	if !st.Firewall || st.DNS == "" || !st.GeoIP.Loaded || st.GeoIP.Error != "" {
		t.Fatalf("pending activation did not succeed after backoff: %+v", st)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("activation retry triggered an unnecessary second download: hits=%d", got)
	}
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "geoip-ru.json"))
	if err != nil || !strings.Contains(string(raw), "10.4.0.0/24") {
		t.Fatalf("recovered country rule set missing expected prefix: %s %v", raw, err)
	}
}

func TestColdStartCountryRecoveryIgnoresUnusedInvalidCategoryDB(t *testing.T) {
	holdMemoryLimit(t)
	ctx, cancel := context.WithCancel(context.Background())

	goodCountryPath := filepath.Join(t.TempDir(), "good-country.mmdb")
	writeGeo(t, goodCountryPath, map[string]string{"10.5.0.0/24": "RU"})
	goodCountryRaw, err := os.ReadFile(goodCountryPath)
	if err != nil {
		t.Fatal(err)
	}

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
		t.Fatalf("daemon exited instead of entering management-only recovery: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("management-only startup callback did not fire")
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
			t.Fatalf("country recovery stayed blocked by unused invalid category DB: %+v", st)
		}
		time.Sleep(20 * time.Millisecond)
	}
	d.mu.Lock()
	catErr := d.geo.categoryErr
	d.mu.Unlock()
	if !errors.Is(catErr, geoip.ErrInvalidTree) {
		t.Fatalf("expected unused category DB to remain flagged invalid, got %v", catErr)
	}
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "geoip-ru.json"))
	if err != nil || !strings.Contains(string(raw), "10.5.0.0/24") {
		t.Fatalf("recovered country rule set missing expected prefix: %s %v", raw, err)
	}
}
