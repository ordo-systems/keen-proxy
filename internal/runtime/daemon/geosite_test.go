package daemon

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/resourceexchange"
	"github.com/sagernet/sing-box/adapter"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestGeoSitePreviewReportsUnavailableStorage(t *testing.T) {
	blocked := filepath.Join(t.TempDir(), "blocked")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{cfg: quietConfig(t), geoRuntime: geoRuntime{nativeSRSDir: filepath.Join(blocked, "native")}}
	_, err := d.PreviewGeoSite(t.Context(), "https://127.0.0.1/geosite.dat")
	if err == nil || !strings.Contains(err.Error(), "GeoSite download storage") {
		t.Fatalf("preview should report unavailable storage: %v", err)
	}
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
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	registered := d.Config()
	registered.GeoSiteURL = url
	if err := d.Apply(ctx, registered); err != nil {
		t.Fatalf("register catalog without selections: %v", err)
	}
	installTestGeoSite(t, d, url, map[string]string{"github": "old.example", "openai": "second.example"})
	tags, err := d.PreviewGeoSite(ctx, url)
	if err != nil || !slices.Equal(tags, []string{"github", "openai"}) {
		t.Fatalf("preview = %v, %v", tags, err)
	}
	digest, err := d.StageGeoSite(ctx, url, []string{"github"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.StageGeoSite(ctx, url, []string{"openai"})
	if err != nil || second == digest {
		t.Fatalf("second selection = %s, %v", second, err)
	}
	if len(d.Config().Groups) != 0 {
		t.Fatal("staging changed the active groups")
	}

	draft := d.Config()
	draft.NativeRuleSets = []model.NativeRuleSet{
		{ID: "geosite", Name: "GeoSite", Digest: digest, URL: url, GeoSiteTags: "github"},
		{ID: "second", Name: "Second", Digest: second, URL: url, GeoSiteTags: "openai"},
	}
	draft.Groups = []model.Group{
		{Name: "Domain routes", Target: model.TargetDirect, NativeRuleSets: []string{"geosite"}},
		{Name: "Second routes", Target: model.TargetDirect, NativeRuleSets: []string{"second"}},
	}
	if err := d.Apply(ctx, draft); err != nil {
		t.Fatal(err)
	}
	retarget := d.Config()
	retarget.GeoSiteURL = "https://mirror.example/geosite.dat"
	for i := range retarget.NativeRuleSets {
		retarget.NativeRuleSets[i].URL = retarget.GeoSiteURL
	}
	if err := d.Apply(ctx, retarget); err == nil || !strings.Contains(err.Error(), "new IDs") {
		t.Fatalf("same selection IDs retargeted: %v", err)
	}

	convert := d.Config()
	convert.NativeRuleSets[0].GeoSiteTags = ""
	convert.NativeRuleSets[0].URL = "https://lists.example/replacement.srs?token=private-replacement-token"
	if err := d.Apply(ctx, convert); err == nil || !strings.Contains(err.Error(), "new IDs") ||
		strings.Contains(err.Error(), "private-replacement-token") {
		t.Fatalf("same selection ID changed parser kind without a safe rejection: %v", err)
	}
	if live := d.Config(); live.Revision != draft.Revision || !slices.Equal(live.NativeRuleSets, draft.NativeRuleSets) {
		t.Fatal("rejected parser conversion changed the live configuration")
	}

	installTestGeoSite(t, d, url, map[string]string{"github": "new.example", "openai": "second.example"})
	if err := d.refreshNativeSRS(ctx, "geosite", false); err != nil {
		t.Fatal(err)
	}
	latest := d.NativeSRSStatuses()[0].ActiveDigest
	if latest == "" || latest == digest {
		t.Fatalf("refresh did not activate a new revision: %s", latest)
	}

	state := d.nativeSRSState["geosite"]
	state.PendingDigest = digest // An earlier usable artifact must not displace latest.
	d.nativeSRSState["geosite"] = state
	var unavailable *resourceexchange.GeoSiteTagUnavailableError
	if err := d.RefreshNativeSRS(ctx, "geosite"); err == nil || errors.As(err, &unavailable) {
		t.Fatalf("blocked destination should be a transient fetch failure: %v", err)
	}
	if status := d.NativeSRSStatuses()[0]; status.ActiveDigest != latest || status.PendingDigest != digest ||
		status.Error == "" || strings.Contains(status.Error, "private-catalog-token") {
		t.Fatalf("fetch failure should preserve active and pending revisions with a safe error: %+v", status)
	}
	state = d.nativeSRSState["geosite"]
	checked := time.Unix(state.CheckedAt, 0)
	if nativeSRSRefreshDue(checked, state) || !nativeSRSRefreshDue(checked.Add(time.Minute), state) {
		t.Fatal("fetch failure with a pending digest did not respect retry backoff")
	}

	installTestGeoSite(t, d, url, map[string]string{"openai": "second.example"})
	if err := d.refreshNativeSRS(ctx, "geosite", false); !errors.As(err, &unavailable) {
		t.Fatalf("scheduled retry did not confirm the unavailable category: %v", err)
	}
	status := d.NativeSRSStatuses()[0]
	if status.ActiveDigest != latest || status.PendingDigest != "" || !strings.Contains(status.Error, "github") {
		t.Fatalf("missing tag should keep the active revision with an error: %+v", status)
	}
	state = d.nativeSRSState["geosite"]
	checked = time.Unix(state.CheckedAt, 0)
	if nativeSRSRefreshDue(checked.Add(24*time.Hour-time.Second), state) ||
		!nativeSRSRefreshDue(checked.Add(24*time.Hour), state) {
		t.Fatal("confirmed missing tag did not return to the daily schedule")
	}
	if status := d.NativeSRSStatuses()[0]; status.ActiveDigest != latest || status.Error != unavailable.Error() {
		t.Fatalf("scheduler did not preserve the active revision and warning: %+v", status)
	}
	restored, err := configstore.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if restored.GeoSiteURL != url || restored.NativeRuleSets[0].URL != url || restored.NativeRuleSets[0].GeoSiteTags != "github" ||
		restored.NativeRuleSets[0].Digest != latest || restored.Groups[0].Target != model.TargetDirect ||
		!slices.Equal(restored.Groups[0].NativeRuleSets, []string{"geosite"}) ||
		restored.NativeRuleSets[1].Digest != second || !slices.Equal(restored.Groups[1].NativeRuleSets, []string{"second"}) {
		t.Fatalf("round trip lost the selection or route: %+v", restored.NativeRuleSets)
	}
	if err := d.RefreshNativeSRS(ctx, "geosite"); err == nil || errors.As(err, &unavailable) {
		t.Fatalf("manual refresh did not bypass the daily schedule and cached catalog: %v", err)
	}
	if status := d.NativeSRSStatuses()[0]; status.ActiveDigest != latest || status.Error == "" {
		t.Fatalf("download failure should keep the active revision with an error: %+v", status)
	}
	stop()
	restarted, _ := startMemoryDaemon(t, path, &gateRunner{}, 256*memoryMiB)
	if status := restarted.NativeSRSStatuses()[0]; status.ActiveDigest != latest || status.RecoveryRequired {
		t.Fatalf("restart did not activate the last verified revision from disk: %+v", status)
	}
}

func TestGeoSitePendingRefreshChecksNewerSharedCatalog(t *testing.T) {
	const url = "https://127.0.0.1/geosite.dat"
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.GeoSiteURL = url
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{})
	t.Cleanup(d.shutdown)
	t.Cleanup(d.closeGeoSite)
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	installTestGeoSite(t, d, url, map[string]string{"github": "old.example", "openai": "second.example"})
	draft := d.Config()
	for _, tag := range []string{"github", "openai"} {
		digest, err := d.StageGeoSite(ctx, url, []string{tag})
		if err != nil {
			t.Fatal(err)
		}
		draft.NativeRuleSets = append(draft.NativeRuleSets, model.NativeRuleSet{ID: tag, Name: tag, Digest: digest, URL: url, GeoSiteTags: tag})
		draft.Groups = append(draft.Groups, model.Group{Name: tag, Target: model.TargetDirect, NativeRuleSets: []string{tag}})
	}
	if err := d.Apply(ctx, draft); err != nil {
		t.Fatal(err)
	}

	inbound, peer := net.Pipe()
	t.Cleanup(func() { peer.Close() })
	flow := d.stats.RoutedConnection(ctx, inbound, adapter.InboundContext{}, nil, tagOutbound{tag: model.TargetDirect})
	t.Cleanup(func() { flow.Close() })
	installTestGeoSite(t, d, url, map[string]string{"github": "queued.example", "openai": "second.example"})
	if err := d.refreshNativeSRS(ctx, "github", false); err != nil {
		t.Fatal(err)
	}
	pending := d.NativeSRSStatuses()[0]
	if pending.ActiveDigest != draft.NativeRuleSets[0].Digest || pending.PendingDigest == "" || pending.PendingDigest == pending.ActiveDigest {
		t.Fatalf("active traffic did not defer the staged candidate: %+v", pending)
	}
	// Replacing the cache with an unrelated preview must neither re-download
	// this source nor discard the pending candidate from its last snapshot.
	const otherURL = "https://127.0.0.1/other.dat"
	installTestGeoSite(t, d, otherURL, map[string]string{"openai": "unrelated.example"})
	if _, err := d.PreviewGeoSite(ctx, otherURL); err != nil {
		t.Fatal(err)
	}
	if err := d.refreshNativeSRS(ctx, "github", false); err != nil {
		t.Fatalf("an unrelated preview invalidated the pending candidate: %v", err)
	}
	if status := d.NativeSRSStatuses()[0]; status.PendingDigest != pending.PendingDigest || status.CheckedAt != pending.CheckedAt {
		t.Fatalf("retry without new matching evidence re-checked the candidate: %+v", status)
	}

	if err := flow.Close(); err != nil {
		t.Fatal(err)
	}
	installTestGeoSite(t, d, url, map[string]string{"openai": "updated-second.example"})
	if err := d.refreshNativeSRS(ctx, "openai", false); err != nil {
		t.Fatal(err)
	}
	if status := d.NativeSRSStatuses()[1]; status.ActiveDigest == "" || status.ActiveDigest == draft.NativeRuleSets[1].Digest {
		t.Fatalf("the other selection did not activate from the newer catalog: %+v", status)
	}
	var unavailable *resourceexchange.GeoSiteTagUnavailableError
	if err := d.refreshNativeSRS(ctx, "github", false); !errors.As(err, &unavailable) {
		t.Fatalf("scheduled retry ignored the newer catalog: %v", err)
	}
	status := d.NativeSRSStatuses()[0]
	if status.ActiveDigest != pending.ActiveDigest || status.PendingDigest != "" || status.Error != unavailable.Error() {
		t.Fatalf("the old pending revision displaced the last verified active revision or warning: %+v", status)
	}
}

func TestGeoSitePendingRefreshAgeAndEvictedEvidence(t *testing.T) {
	const catalog = "https://lists.example/geosite.dat"
	checked := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	state := NativeSRSStatus{CheckedAt: checked.Unix(), pendingGeoSiteVersion: 1, source: model.NativeRuleSet{URL: catalog}}
	d := &Daemon{geoRuntime: geoRuntime{geoSiteLastApplied: geoSiteSnapshot{url: catalog, generation: 1}}}
	if d.geoSitePendingNeedsCheck(checked.Add(24*time.Hour-time.Second), state) ||
		!d.geoSitePendingNeedsCheck(checked.Add(24*time.Hour), state) {
		t.Fatal("only the daily age limit should invalidate a pending candidate from the last known snapshot")
	}
	d.geoSiteLastApplied.generation++
	if !d.geoSitePendingNeedsCheck(checked, state) {
		t.Fatal("evicting a newer matching catalog lost the evidence needed to reject stale pending activation")
	}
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
	if err != nil {
		t.Fatal(err)
	}
	cfg.NativeRuleSets = []model.NativeRuleSet{{ID: "feed", Name: "Feed", URL: url, GeoSiteTags: "github", Digest: old}}
	cfg.Groups = []model.Group{{Name: "Original", Target: model.TargetDirect, NativeRuleSets: []string{"feed"}}}
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	reader := installTestGeoSite(t, d, url, map[string]string{"github": "new.example"})
	var committed string
	reader.onRead = func() {
		next := d.Config()
		next.Groups[0].Name = "Edited"
		if err := d.Apply(ctx, next); err != nil {
			t.Fatal(err)
		}
		committed = next.Revision
	}
	if err := d.refreshNativeSRS(ctx, "feed", false); !errors.Is(err, ErrNativeSRSUnknown) {
		t.Fatalf("refresh across Apply returned %v", err)
	}
	if got := d.Config(); got.Revision != committed || got.Groups[0].Name != "Edited" || got.NativeRuleSets[0].Digest != old {
		t.Fatal("stale refresh displaced the user revision")
	}

	reader.onRead = func() {
		d.mu.Lock()
		d.apply.rollbackPending = d.cfg
		d.mu.Unlock()
	}
	err = d.refreshNativeSRS(ctx, "feed", false)
	d.mu.Lock()
	d.apply.rollbackPending = nil
	d.mu.Unlock()
	if !errors.Is(err, ErrNativeSRSActivationBlocked) {
		t.Fatalf("refresh during rollback returned %v", err)
	}
	pending := d.NativeSRSStatuses()[0]
	if pending.ActiveDigest != old || pending.PendingDigest == "" || pending.PendingDigest == old {
		t.Fatalf("candidate not deferred during rollback: %+v", pending)
	}
	if err := d.refreshNativeSRS(ctx, "feed", false); err != nil {
		t.Fatal(err)
	}
	if got := d.NativeSRSStatuses()[0]; got.ActiveDigest != pending.PendingDigest || got.PendingDigest != "" {
		t.Fatalf("deferred candidate did not activate after recovery: %+v", got)
	}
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
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	if _, err := file.Write(database); err != nil {
		t.Fatal(err)
	}
	reader := &geoSiteTestReader{ReaderAt: file}
	catalog, err := resourceexchange.ReadGeoSite(reader, int64(len(database)))
	if err != nil {
		t.Fatal(err)
	}
	d.nativeSRSWork.Lock()
	defer d.nativeSRSWork.Unlock()
	d.cacheGeoSite(geoSiteDownload{geoSiteSnapshot: geoSiteSnapshot{url: url}, file: file, catalog: catalog, expires: time.Now().Add(time.Minute)})
	return reader
}
