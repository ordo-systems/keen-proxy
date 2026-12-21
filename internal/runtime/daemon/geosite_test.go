package daemon

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/resourceexchange"
)

func TestGeoSitePreviewReportsUnavailableStorage(t *testing.T) {
	blocked := filepath.Join(t.TempDir(), "blocked")
	require.NoError(t, os.WriteFile(blocked, nil, 0o600))
	d := &Daemon{cfg: quietConfig(t), geoRuntime: geoRuntime{nativeSRSDir: filepath.Join(blocked, "native")}}
	_, err := d.PreviewGeoSite(t.Context(), "https://127.0.0.1/geosite.dat")
	require.ErrorContains(t, err, "GeoSite download storage", "preview should report unavailable storage")
}

func TestGeoSiteApplyRefreshAndUnavailableCategory(t *testing.T) {
	ctx := t.Context()
	const url = "https://127.0.0.1/geosite.dat?token=private-catalog-token"
	cfg := quietConfig(t)
	cfg.System.MemoryLimitMiB = new(model.MemoryLimitMiB(256))
	path := writeSavedConfig(t, cfg)
	d := newMemoryDaemon(t, path, &gateRunner{})
	stop := sync.OnceFunc(d.shutdown)
	t.Cleanup(stop)
	t.Cleanup(d.closeGeoSite)
	require.NoError(t, d.Apply(ctx, cfg))
	registered := d.Config()
	registered.GeoSiteURL = url
	require.NoError(t, d.Apply(ctx, registered), "register catalog without selections")
	installTestGeoSite(t, d, url, map[string]string{"github": "old.example", "openai": "second.example"})
	tags, err := d.PreviewGeoSite(ctx, url)
	require.NoError(t, err)
	require.Equal(t, []string{"github", "openai"}, tags, "preview")
	digest, err := d.StageGeoSite(ctx, url, []string{"github"})
	require.NoError(t, err)
	second, err := d.StageGeoSite(ctx, url, []string{"openai"})
	require.NoError(t, err)
	require.NotEqual(t, digest, second, "second selection")
	require.Empty(t, d.Config().Groups, "staging changed the active groups")

	draft := d.Config()
	draft.NativeRuleSets = []model.NativeRuleSet{
		{ID: "geosite", Name: "GeoSite", Digest: digest, URL: url, GeoSiteTags: "github"},
		{ID: "second", Name: "Second", Digest: second, URL: url, GeoSiteTags: "openai"},
	}
	draft.Groups = []model.Group{
		{Name: "Domain routes", Target: model.TargetDirect, NativeRuleSets: []string{"geosite"}},
		{Name: "Second routes", Target: model.TargetDirect, NativeRuleSets: []string{"second"}},
	}
	require.NoError(t, d.Apply(ctx, draft))
	retarget := d.Config()
	retarget.GeoSiteURL = "https://mirror.example/geosite.dat"
	for i := range retarget.NativeRuleSets {
		retarget.NativeRuleSets[i].URL = retarget.GeoSiteURL
	}
	require.ErrorContains(t, d.Apply(ctx, retarget), "new IDs", "same selection IDs retargeted")

	convert := d.Config()
	convert.NativeRuleSets[0].GeoSiteTags = ""
	convert.NativeRuleSets[0].URL = "https://lists.example/replacement.srs?token=private-replacement-token"
	err = d.Apply(ctx, convert)
	require.ErrorContains(t, err, "new IDs", "same selection ID changed parser kind without a safe rejection")
	require.NotContains(t, err.Error(), "private-replacement-token", "same selection ID changed parser kind without a safe rejection")
	live := d.Config()
	require.Equal(t, draft.Revision, live.Revision, "rejected parser conversion changed the live configuration")
	require.Equal(t, draft.NativeRuleSets, live.NativeRuleSets, "rejected parser conversion changed the live configuration")

	installTestGeoSite(t, d, url, map[string]string{"github": "new.example", "openai": "second.example"})
	require.NoError(t, d.refreshNativeSRS(ctx, "geosite", false))
	latest := d.NativeSRSStatuses()[0].ActiveDigest
	require.NotEmpty(t, latest, "refresh did not activate a new revision")
	require.NotEqual(t, digest, latest, "refresh did not activate a new revision")

	state := d.nativeSRSState["geosite"]
	state.PendingDigest = digest // An earlier usable artifact must not displace latest.
	d.nativeSRSState["geosite"] = state
	var unavailable *resourceexchange.GeoSiteTagUnavailableError
	err = d.RefreshNativeSRS(ctx, "geosite")
	require.Error(t, err, "blocked destination should be a transient fetch failure")
	require.False(t, errors.As(err, &unavailable), "blocked destination should be a transient fetch failure: %v", err)
	status := d.NativeSRSStatuses()[0]
	require.Equal(t, latest, status.ActiveDigest, "fetch failure should preserve active and pending revisions with a safe error: %+v", status)
	require.Equal(t, digest, status.PendingDigest, "fetch failure should preserve active and pending revisions with a safe error: %+v", status)
	require.NotEmpty(t, status.Error, "fetch failure should preserve active and pending revisions with a safe error: %+v", status)
	require.NotContains(t, status.Error, "private-catalog-token", "fetch failure should preserve active and pending revisions with a safe error: %+v", status)
	state = d.nativeSRSState["geosite"]
	checked := time.Unix(state.CheckedAt, 0)
	require.False(t, nativeSRSRefreshDue(checked, state), "fetch failure with a pending digest did not respect retry backoff")
	require.True(t, nativeSRSRefreshDue(checked.Add(time.Minute), state), "fetch failure with a pending digest did not respect retry backoff")

	installTestGeoSite(t, d, url, map[string]string{"openai": "second.example"})
	require.ErrorAs(t, d.refreshNativeSRS(ctx, "geosite", false), &unavailable, "scheduled retry did not confirm the unavailable category")
	status = d.NativeSRSStatuses()[0]
	require.Equal(t, latest, status.ActiveDigest, "missing tag should keep the active revision with an error: %+v", status)
	require.Empty(t, status.PendingDigest, "missing tag should keep the active revision with an error: %+v", status)
	require.Contains(t, status.Error, "github", "missing tag should keep the active revision with an error: %+v", status)
	state = d.nativeSRSState["geosite"]
	checked = time.Unix(state.CheckedAt, 0)
	require.False(t, nativeSRSRefreshDue(checked.Add(24*time.Hour-time.Second), state), "confirmed missing tag did not return to the daily schedule")
	require.True(t, nativeSRSRefreshDue(checked.Add(24*time.Hour), state), "confirmed missing tag did not return to the daily schedule")
	status = d.NativeSRSStatuses()[0]
	require.Equal(t, latest, status.ActiveDigest, "scheduler did not preserve the active revision and warning: %+v", status)
	require.Equal(t, unavailable.Error(), status.Error, "scheduler did not preserve the active revision and warning: %+v", status)
	restored, err := configstore.Load(path)
	require.NoError(t, err)
	require.Equal(t, url, restored.GeoSiteURL, "round trip lost the selection or route: %+v", restored.NativeRuleSets)
	require.Equal(t, url, restored.NativeRuleSets[0].URL)
	require.Equal(t, "github", restored.NativeRuleSets[0].GeoSiteTags)
	require.Equal(t, latest, restored.NativeRuleSets[0].Digest)
	require.Equal(t, model.TargetDirect, restored.Groups[0].Target)
	require.Equal(t, []string{"geosite"}, restored.Groups[0].NativeRuleSets)
	require.Equal(t, second, restored.NativeRuleSets[1].Digest)
	require.Equal(t, []string{"second"}, restored.Groups[1].NativeRuleSets)
	err = d.RefreshNativeSRS(ctx, "geosite")
	require.Error(t, err, "manual refresh did not bypass the daily schedule and cached catalog")
	require.False(t, errors.As(err, &unavailable), "manual refresh did not bypass the daily schedule and cached catalog: %v", err)
	status = d.NativeSRSStatuses()[0]
	require.Equal(t, latest, status.ActiveDigest, "download failure should keep the active revision with an error: %+v", status)
	require.NotEmpty(t, status.Error, "download failure should keep the active revision with an error: %+v", status)
	stop()
	restarted, _ := startMemoryDaemon(t, path, &gateRunner{}, 256*memoryMiB)
	status = restarted.NativeSRSStatuses()[0]
	require.Equal(t, latest, status.ActiveDigest, "restart did not activate the last verified revision from disk: %+v", status)
	require.False(t, status.RecoveryRequired, "restart did not activate the last verified revision from disk: %+v", status)
}

func TestGeoSitePendingRefreshChecksNewerSharedCatalog(t *testing.T) {
	const url = "https://127.0.0.1/geosite.dat"
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.GeoSiteURL = url
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{})
	t.Cleanup(d.shutdown)
	t.Cleanup(d.closeGeoSite)
	require.NoError(t, d.Apply(ctx, cfg))
	installTestGeoSite(t, d, url, map[string]string{"github": "old.example", "openai": "second.example"})
	draft := d.Config()
	for _, tag := range []string{"github", "openai"} {
		digest, err := d.StageGeoSite(ctx, url, []string{tag})
		require.NoError(t, err)
		draft.NativeRuleSets = append(draft.NativeRuleSets, model.NativeRuleSet{ID: tag, Name: tag, Digest: digest, URL: url, GeoSiteTags: tag})
		draft.Groups = append(draft.Groups, model.Group{Name: tag, Target: model.TargetDirect, NativeRuleSets: []string{tag}})
	}
	require.NoError(t, d.Apply(ctx, draft))

	inbound, peer := net.Pipe()
	t.Cleanup(func() { peer.Close() })
	flow := d.stats.RoutedConnection(ctx, inbound, adapter.InboundContext{}, nil, tagOutbound{tag: model.TargetDirect})
	t.Cleanup(func() { flow.Close() })
	installTestGeoSite(t, d, url, map[string]string{"github": "queued.example", "openai": "second.example"})
	require.NoError(t, d.refreshNativeSRS(ctx, "github", false))
	pending := d.NativeSRSStatuses()[0]
	require.Equal(t, draft.NativeRuleSets[0].Digest, pending.ActiveDigest, "active traffic did not defer the staged candidate: %+v", pending)
	require.NotEmpty(t, pending.PendingDigest, "active traffic did not defer the staged candidate: %+v", pending)
	require.NotEqual(t, pending.ActiveDigest, pending.PendingDigest, "active traffic did not defer the staged candidate: %+v", pending)
	// Replacing the cache with an unrelated preview must neither re-download
	// this source nor discard the pending candidate from its last snapshot.
	const otherURL = "https://127.0.0.1/other.dat"
	installTestGeoSite(t, d, otherURL, map[string]string{"openai": "unrelated.example"})
	_, err := d.PreviewGeoSite(ctx, otherURL)
	require.NoError(t, err)
	require.NoError(t, d.refreshNativeSRS(ctx, "github", false), "an unrelated preview invalidated the pending candidate")
	status := d.NativeSRSStatuses()[0]
	require.Equal(t, pending.PendingDigest, status.PendingDigest, "retry without new matching evidence re-checked the candidate: %+v", status)
	require.Equal(t, pending.CheckedAt, status.CheckedAt, "retry without new matching evidence re-checked the candidate: %+v", status)

	require.NoError(t, flow.Close())
	installTestGeoSite(t, d, url, map[string]string{"openai": "updated-second.example"})
	require.NoError(t, d.refreshNativeSRS(ctx, "openai", false))
	status = d.NativeSRSStatuses()[1]
	require.NotEmpty(t, status.ActiveDigest, "the other selection did not activate from the newer catalog: %+v", status)
	require.NotEqual(t, draft.NativeRuleSets[1].Digest, status.ActiveDigest, "the other selection did not activate from the newer catalog: %+v", status)
	var unavailable *resourceexchange.GeoSiteTagUnavailableError
	require.ErrorAs(t, d.refreshNativeSRS(ctx, "github", false), &unavailable, "scheduled retry ignored the newer catalog")
	status = d.NativeSRSStatuses()[0]
	require.Equal(t, pending.ActiveDigest, status.ActiveDigest, "the old pending revision displaced the last verified active revision or warning: %+v", status)
	require.Empty(t, status.PendingDigest, "the old pending revision displaced the last verified active revision or warning: %+v", status)
	require.Equal(t, unavailable.Error(), status.Error, "the old pending revision displaced the last verified active revision or warning: %+v", status)
}

func TestGeoSitePendingRefreshAgeAndEvictedEvidence(t *testing.T) {
	const catalog = "https://lists.example/geosite.dat"
	checked := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	state := NativeSRSStatus{CheckedAt: checked.Unix(), pendingGeoSiteVersion: 1, source: model.NativeRuleSet{URL: catalog}}
	d := &Daemon{geoRuntime: geoRuntime{geoSiteLastApplied: geoSiteSnapshot{url: catalog, generation: 1}}}
	require.False(t, d.geoSitePendingNeedsCheck(checked.Add(24*time.Hour-time.Second), state), "only the daily age limit should invalidate a pending candidate from the last known snapshot")
	require.True(t, d.geoSitePendingNeedsCheck(checked.Add(24*time.Hour), state), "only the daily age limit should invalidate a pending candidate from the last known snapshot")
	d.geoSiteLastApplied.generation++
	require.True(t, d.geoSitePendingNeedsCheck(checked, state), "evicting a newer matching catalog lost the evidence needed to reject stale pending activation")
}

// A catalog read happens after the refresh snapshots its source and before
// activation. Interleave a state change there without sleeps or network I/O.
type geoSiteTestReader struct {
	io.ReaderAt
	onRead func()
}

func (r *geoSiteTestReader) ReadAt(p []byte, off int64) (int, error) {
	if f := r.onRead; f != nil {
		r.onRead = nil
		f()
	}
	return r.ReaderAt.ReadAt(p, off)
}

func TestGeoSiteRefreshRechecksActivation(t *testing.T) {
	const url = "https://127.0.0.1/geosite.dat"
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.GeoSiteURL = url
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{})
	t.Cleanup(d.shutdown)
	t.Cleanup(d.closeGeoSite)
	old, err := d.StageNativeSRS(ctx, nativeSRSFixture(t, "old.example"))
	require.NoError(t, err)
	cfg.NativeRuleSets = []model.NativeRuleSet{{ID: "feed", Name: "Feed", URL: url, GeoSiteTags: "github", Digest: old}}
	cfg.Groups = []model.Group{{Name: "Original", Target: model.TargetDirect, NativeRuleSets: []string{"feed"}}}
	require.NoError(t, d.Apply(ctx, cfg))
	reader := installTestGeoSite(t, d, url, map[string]string{"github": "new.example"})
	var committed string
	reader.onRead = func() {
		next := d.Config()
		next.Groups[0].Name = "Edited"
		require.NoError(t, d.Apply(ctx, next))
		committed = next.Revision
	}
	require.ErrorIs(t, d.refreshNativeSRS(ctx, "feed", false), ErrNativeSRSUnknown, "refresh across Apply")
	gotCfg := d.Config()
	require.Equal(t, committed, gotCfg.Revision, "stale refresh displaced the user revision")
	require.Equal(t, "Edited", gotCfg.Groups[0].Name, "stale refresh displaced the user revision")
	require.Equal(t, old, gotCfg.NativeRuleSets[0].Digest, "stale refresh displaced the user revision")

	reader.onRead = func() {
		d.mu.Lock()
		d.apply.rollbackPending = d.cfg
		d.mu.Unlock()
	}
	err = d.refreshNativeSRS(ctx, "feed", false)
	d.mu.Lock()
	d.apply.rollbackPending = nil
	d.mu.Unlock()
	require.ErrorIs(t, err, ErrNativeSRSActivationBlocked, "refresh during rollback")
	pending := d.NativeSRSStatuses()[0]
	require.Equal(t, old, pending.ActiveDigest, "candidate not deferred during rollback: %+v", pending)
	require.NotEmpty(t, pending.PendingDigest, "candidate not deferred during rollback: %+v", pending)
	require.NotEqual(t, old, pending.PendingDigest, "candidate not deferred during rollback: %+v", pending)
	require.NoError(t, d.refreshNativeSRS(ctx, "feed", false))
	got := d.NativeSRSStatuses()[0]
	require.Equal(t, pending.PendingDigest, got.ActiveDigest, "deferred candidate did not activate after recovery: %+v", got)
	require.Empty(t, got.PendingDigest, "deferred candidate did not activate after recovery: %+v", got)
}

func installTestGeoSite(t *testing.T, d *Daemon, url string, tags map[string]string) *geoSiteTestReader {
	t.Helper()
	wireString := func(field protowire.Number, value string) []byte {
		return protowire.AppendString(protowire.AppendTag(nil, field, protowire.BytesType), value)
	}
	var database []byte
	for tag, domain := range tags {
		name := wireString(1, tag)
		domainRecord := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 3)
		domainRecord = append(domainRecord, wireString(2, domain)...)
		entry := append(name, wireString(2, string(domainRecord))...)
		database = append(database, wireString(1, string(entry))...)
	}
	file, err := os.Create(filepath.Join(t.TempDir(), "geosite.dat"))
	require.NoError(t, err)
	t.Cleanup(func() { file.Close() })
	_, err = file.Write(database)
	require.NoError(t, err)
	reader := &geoSiteTestReader{ReaderAt: file}
	catalog, err := resourceexchange.ReadGeoSite(reader, int64(len(database)))
	require.NoError(t, err)
	d.nativeSRSWork.Lock()
	defer d.nativeSRSWork.Unlock()
	d.cacheGeoSite(geoSiteDownload{geoSiteSnapshot: geoSiteSnapshot{url: url}, file: file, catalog: catalog, expires: time.Now().Add(time.Minute)})
	return reader
}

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
