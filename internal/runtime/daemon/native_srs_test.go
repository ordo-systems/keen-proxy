package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
)

func nativeSRSFixture(t *testing.T, domains ...string) []byte {
	t.Helper()
	var out bytes.Buffer
	set := option.PlainRuleSet{Rules: make([]option.HeadlessRule, 0, len(domains))}
	for _, domain := range domains {
		set.Rules = append(set.Rules, option.HeadlessRule{Type: "default", DefaultOptions: option.DefaultHeadlessRule{
			Domain: []string{domain},
		}})
	}
	require.NoError(t, srs.Write(&out, set, 2))
	return out.Bytes()
}

func TestNativeSRSStagingAndMissingApply(t *testing.T) {
	cfg := quietConfig(t)
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{})
	t.Cleanup(d.shutdown)
	ctx := t.Context()
	require.NoError(t, d.Apply(ctx, cfg))
	draft := d.Config()
	draft.NativeRuleSets = []model.NativeRuleSet{{ID: "test-set", Name: "Test set", Digest: strings.Repeat("a", 64)}}
	draft.Groups = []model.Group{{Name: "Test group", Target: model.TargetDirect, NativeRuleSets: []string{"test-set"}}}
	require.ErrorIs(t, d.Apply(ctx, draft), ErrNativeSRSMissing, "apply without file")
	_, err := d.StageNativeSRS(ctx, []byte("not SRS"))
	require.Error(t, err, "malformed upload was accepted")
	want := nativeSRSFixture(t, "fixture.example")
	digest, err := d.StageNativeSRS(ctx, want)
	require.NoError(t, err)
	active := d.Config()
	require.Empty(t, active.NativeRuleSets, "staging changed the active configuration")
	require.Equal(t, cfg.Revision, active.Revision, "staging changed the active configuration")
	draft.NativeRuleSets[0].Digest = digest
	require.NoError(t, d.Apply(ctx, draft))
	file, err := d.OpenNativeSRS(digest)
	require.NoError(t, err)
	got, err := io.ReadAll(file)
	file.Close()
	require.NoError(t, err, "export read")
	require.Equal(t, want, got, "export changed bytes")
	require.NoError(t, os.WriteFile(model.NativeRuleSetPath(d.nativeSRSDir, digest), []byte("damaged"), 0o600))
	file, err = d.OpenNativeSRS(digest)
	if file != nil {
		file.Close()
	}
	require.ErrorIs(t, err, ErrNativeSRSMissing, "damaged cache read")
}

func TestNativeSRSRestartRecoveryWithUnavailableTopology(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.Intercept.Mode = model.InterceptRedirect
	data := nativeSRSFixture(t, "restart.example")
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	cfg.NativeRuleSets = []model.NativeRuleSet{{ID: "test-set", Name: "Test set", Digest: digest}}
	cfg.Groups = []model.Group{{Name: "Test group", Target: model.TargetDirect, NativeRuleSets: []string{"test-set"}}}
	path := writeSavedConfig(t, cfg)
	dir := model.NativeRuleSetDir(path)
	require.NoError(t, os.Mkdir(dir, 0o700))
	blob := model.NativeRuleSetPath(dir, digest)
	require.NoError(t, os.WriteFile(blob, data, 0o600))
	start := func(d *Daemon) (<-chan struct{}, error) { return d.startLocked(ctx, d.applyLocked) }
	newDaemon := func() *Daemon { return newMemoryDaemon(t, path, &gateRunner{}) }
	t.Run("intact", func(t *testing.T) {
		d := newDaemon()
		t.Cleanup(d.shutdown)
		blocked, err := start(d)
		require.NoError(t, err, "cold start with intact SRS")
		require.Nil(t, blocked, "cold start with intact SRS")
		got := d.NativeSRSStatuses()[0]
		require.Equal(t, digest, got.ActiveDigest, "intact SRS not active: %+v", got)
		require.False(t, got.RecoveryRequired, "intact SRS not active: %+v", got)
	})
	require.NoError(t, os.Remove(blob))
	d := newDaemon()
	t.Cleanup(d.shutdown)
	probe := d.readTopology
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{}, errors.New("topology unavailable")
	}
	blocked, err := start(d)
	require.NoError(t, err, "cold start with two failures")
	require.NotNil(t, blocked, "cold start with two failures")
	got := d.NativeSRSStatuses()[0]
	require.True(t, got.RecoveryRequired, "missing SRS not reported in inactive state: %+v", got)
	require.Empty(t, got.ActiveDigest, "missing SRS not reported in inactive state: %+v", got)
	d.readTopology = probe
	require.ErrorIs(t, d.RetrySavedTProxy(ctx), ErrNativeSRSMissing, "retry without binary")
	staged, err := d.StageNativeSRS(ctx, data)
	require.NoError(t, err, "stage recovery SRS")
	require.Equal(t, digest, staged, "stage recovery SRS")
	require.NoError(t, d.Apply(ctx, d.Config()))
	got = d.NativeSRSStatuses()[0]
	require.Equal(t, digest, got.ActiveDigest, "restored SRS not active: %+v", got)
	require.False(t, got.RecoveryRequired, "restored SRS not active: %+v", got)
}

func TestNativeSRSBackupRejectsBlobSymlink(t *testing.T) {
	cfg := quietConfig(t)
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{})
	t.Cleanup(d.shutdown)
	digest, err := d.StageNativeSRS(t.Context(), nativeSRSFixture(t, "fixture.example"))
	require.NoError(t, err)
	blob := model.NativeRuleSetPath(d.nativeSRSDir, digest)
	outside := filepath.Join(t.TempDir(), "backup.srs")
	require.NoError(t, os.Rename(blob, outside))
	require.NoError(t, os.Symlink(outside, blob))
	file, err := d.OpenNativeSRS(digest)
	if file != nil {
		file.Close()
	}
	require.Nil(t, file, "backup followed blob symlink")
	require.ErrorIs(t, err, ErrNativeSRSMissing, "backup followed blob symlink")
}

func TestNativeSRSRefreshKeepsPreviousVersionForRollback(t *testing.T) {
	cfg := quietConfig(t)
	path := writeSavedConfig(t, cfg)
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	ctx := t.Context()
	old, err := d.StageNativeSRS(ctx, nativeSRSFixture(t, "old.example"))
	require.NoError(t, err)
	candidate, err := d.StageNativeSRS(ctx, nativeSRSFixture(t, "new.example", "second.example"))
	require.NoError(t, err)
	cfg.NativeRuleSets = []model.NativeRuleSet{{ID: "feed", Name: "Feed", URL: "https://example.com/feed.srs", Digest: old}}
	cfg.Groups = []model.Group{{Name: "Feed group", Target: model.TargetDirect, NativeRuleSets: []string{"feed"}}}
	require.NoError(t, d.Apply(ctx, cfg))
	// Resume application of already validated bytes without reaching an HTTP host.
	state := d.nativeSRSState["feed"]
	state.PendingDigest = strings.Repeat("b", 64)
	d.nativeSRSState["feed"] = state
	require.Error(t, d.refreshNativeSRS(ctx, "feed", false), "missing candidate was accepted")
	require.Equal(t, old, d.Config().NativeRuleSets[0].Digest, "rejected activation changed active digest")
	state = d.nativeSRSState["feed"]
	state.PendingDigest = candidate
	d.nativeSRSState["feed"] = state
	status := d.NativeSRSStatuses()[0]
	require.Equal(t, old, status.ActiveDigest, "pending digest must not change active rule count: %+v", status)
	require.Equal(t, 1, status.ActiveRuleCount, "pending digest must not change active rule count: %+v", status)
	require.Equal(t, candidate, status.PendingDigest, "pending digest must not change active rule count: %+v", status)
	d.opt.ConfigPath = t.TempDir()
	require.ErrorIs(t, d.refreshNativeSRS(ctx, "feed", false), ErrConfigNotSaved, "refresh with blocked persistence")
	status = d.NativeSRSStatuses()[0]
	require.Equal(t, candidate, status.ActiveDigest, "live unsaved version: %+v", status)
	require.Equal(t, 2, status.ActiveRuleCount, "live unsaved version: %+v", status)
	require.Contains(t, status.Error, "save is pending", "live unsaved version: %+v", status)
	d.mu.Lock()
	d.opt.ConfigPath = path
	d.retryPersistLocked()
	d.mu.Unlock()
	status = d.NativeSRSStatuses()[0]
	require.Equal(t, candidate, status.ActiveDigest, "live version after retry: %+v", status)
	require.Empty(t, status.Error, "live version after retry: %+v", status)
	require.Equal(t, candidate, d.Config().NativeRuleSets[0].Digest, "active digest")
	previous, err := d.PreviousConfig()
	require.NoError(t, err, "previous configuration not retained")
	require.Len(t, previous.NativeRuleSets, 1, "previous configuration not retained")
	require.Equal(t, old, previous.NativeRuleSets[0].Digest, "previous configuration not retained")
	expired := time.Now().Add(-2 * nativeSRSStageLifetime)
	require.NoError(t, os.Chtimes(model.NativeRuleSetPath(d.nativeSRSDir, old), expired, expired))
	_, err = d.StageNativeSRS(ctx, nativeSRSFixture(t, "another.example"))
	require.NoError(t, err)
	// Reopen the prior blob with a cold metadata cache, as after restart.
	d.mu.Lock()
	clear(d.nativeSRSRuleCounts)
	d.mu.Unlock()
	require.NoError(t, d.Apply(ctx, previous), "rollback to prior asset")
	status = d.NativeSRSStatuses()[0]
	require.Equal(t, old, status.ActiveDigest, "rollback did not restore the matching count: %+v", status)
	require.Equal(t, 1, status.ActiveRuleCount, "rollback did not restore the matching count: %+v", status)
}

func TestNativeSRSDailyScheduleAndPendingActivation(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	state := NativeSRSStatus{CheckedAt: now.Unix()}
	require.False(t, nativeSRSRefreshDue(now.Add(23*time.Hour), state), "daily refresh was not scheduled at 24 hours")
	require.True(t, nativeSRSRefreshDue(now.Add(24*time.Hour), state), "daily refresh was not scheduled at 24 hours")
	state.PendingDigest = strings.Repeat("a", 64)
	require.True(t, nativeSRSRefreshDue(now, state), "pending validated data should retry activation without waiting for another download")
}

func TestNativeSRSCollectRetention(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "synthetic.yaml")
	digest := func(token string) string { return strings.Repeat(token, 64) }
	cfg := func(token string) *model.Config {
		c := &model.Config{NativeRuleSets: []model.NativeRuleSet{{
			ID: "synthetic", Name: "Synthetic", Digest: digest(token),
		}}}
		c.Defaults()
		return c
	}
	mustNativeSRSCollectFixture(t, configstore.Save(path, cfg("a")))
	mustNativeSRSCollectFixture(t, configstore.Save(path, cfg("b")))
	d := &Daemon{
		cfg: cfg("c"),
		apply: applyRuntime{
			unsaved:         cfg("d"),
			rollbackPending: cfg("e"),
		},
		geoRuntime: geoRuntime{nativeSRSState: map[string]NativeSRSStatus{"synthetic": {PendingDigest: digest("f")}}},
	}
	d.opt.ConfigPath = path
	now := time.Now()
	old, fresh := now.Add(-25*time.Hour), now.Add(-23*time.Hour)
	for _, file := range []struct {
		name string
		size int
		when time.Time
	}{
		{digest("a") + ".srs", 1, old}, // Saved previous.
		{digest("b") + ".srs", 2, old}, // Saved current, distinct from live.
		{digest("c") + ".srs", 3, old}, // Live.
		{digest("d") + ".srs", 4, old}, // Unsaved.
		{digest("e") + ".srs", 5, old}, // Pending rollback.
		{digest("f") + ".srs", 6, old}, // Pending activation.
		{digest("0") + ".srs", 7, old}, // Expired unreferenced blob.
		{digest("1") + ".srs", 8, fresh},
		{digest("2") + ".srs", 9, old}, // The replacement is neither counted nor removed.
		{".stage-stale", 10, old},
		{".stage-fresh", 11, fresh},
		{strings.Repeat("AB", 32) + ".srs", 12, old}, // Not a valid stored digest.
		{digest("3") + ".srs.bak", 13, old},
		{".stage", 14, old}, // Not owned staging.
	} {
		writeNativeSRSCollectFixture(t, dir, file.name, make([]byte, file.size), file.when)
	}
	target := filepath.Join(t.TempDir(), "synthetic-target")
	writeNativeSRSCollectFixture(t, filepath.Dir(target), filepath.Base(target), []byte("target data"), old)
	mustNativeSRSCollectFixture(t, os.Symlink(target, filepath.Join(dir, ".stage-link")))
	mustNativeSRSCollectFixture(t, os.Mkdir(filepath.Join(dir, ".stage-directory"), 0o700))
	writeNativeSRSCollectFixture(t, filepath.Join(dir, ".stage-directory"), "child", []byte("nested data"), old)

	used, err := d.collectNativeSRSLocked(dir, digest("2"))
	assert.Equal(t, int64(79), used, "used bytes")
	assert.NoError(t, err, "collect native SRS")
	want := []string{
		".stage", ".stage-directory", ".stage-fresh", ".stage-link",
		digest("1") + ".srs", digest("2") + ".srs", digest("3") + ".srs.bak", strings.Repeat("AB", 32) + ".srs",
		digest("a") + ".srs", digest("b") + ".srs", digest("c") + ".srs",
		digest("d") + ".srs", digest("e") + ".srs", digest("f") + ".srs",
	}
	entries, err := os.ReadDir(dir)
	mustNativeSRSCollectFixture(t, err)
	got := make([]string, 0, len(entries))
	for _, entry := range entries {
		got = append(got, entry.Name())
	}
	assert.Equal(t, want, got, "remaining entries")
	for _, file := range []struct{ path, want string }{
		{target, "target data"}, {filepath.Join(dir, ".stage-directory", "child"), "nested data"},
	} {
		got, err := os.ReadFile(file.path)
		assert.NoError(t, err, "%s read", file.path)
		assert.Equal(t, file.want, string(got), "%s contents", file.path)
	}
}

func TestNativeSRSCollectHistory(t *testing.T) {
	for _, tt := range []struct {
		name         string
		root         string
		previous     string
		wantRetained bool
	}{
		{name: "no configured history"},
		{name: "missing configuration"},
		{name: "no predecessor", root: "schema_version: 1\n"},
		{name: "unreadable current", root: "unrecognized: true\n", previous: "schema_version: 1\n", wantRetained: true},
		{name: "unreadable predecessor", root: "schema_version: 1\n", previous: "[", wantRetained: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			d := &Daemon{}
			if tt.name != "no configured history" {
				d.opt.ConfigPath = filepath.Join(dir, "synthetic.yaml")
				if tt.root != "" {
					mustNativeSRSCollectFixture(t, os.WriteFile(d.opt.ConfigPath, []byte(tt.root), 0o600))
				}
				if tt.previous != "" {
					mustNativeSRSCollectFixture(t, os.WriteFile(d.opt.ConfigPath+".previous", []byte(tt.previous), 0o600))
				}
			}
			blobs := t.TempDir()
			name := ".stage-old"
			writeNativeSRSCollectFixture(t, blobs, name, []byte("old"), time.Now().Add(-25*time.Hour))
			used, err := d.collectNativeSRSLocked(blobs, "")
			got, readErr := os.ReadFile(filepath.Join(blobs, name))
			if tt.wantRetained {
				assert.Equal(t, int64(3), used, "unknown history used bytes")
				assert.NoError(t, err, "unknown history collect error")
				assert.NoError(t, readErr, "unknown history read error")
				assert.Equal(t, "old", string(got), "unknown history contents")
			} else {
				assert.Zero(t, used, "absent history used bytes")
				assert.NoError(t, err, "absent history collect error")
				assert.ErrorIs(t, readErr, os.ErrNotExist, "absent history read error")
			}
		})
	}
}

func TestNativeSRSCollectErrors(t *testing.T) {
	check := func(t *testing.T, dir, replacing string, wantErr error, wantOp, wantName string) {
		t.Helper()
		used, err := (&Daemon{}).collectNativeSRSLocked(dir, replacing)
		var pathErr *os.PathError
		assert.Zero(t, used, "collect bytes")
		assert.ErrorIs(t, err, wantErr, "collect error")
		if assert.ErrorAs(t, err, &pathErr, "collect path error") {
			assert.Equal(t, wantOp, pathErr.Op, "collect path error op")
			assert.Equal(t, wantName, filepath.Base(pathErr.Path), "collect path error name")
		}
	}
	t.Run("read directory", func(t *testing.T) {
		check(t, filepath.Join(t.TempDir(), "missing"), "", os.ErrNotExist, "open", "missing")
	})
	t.Run("replacement is skipped before stat", func(t *testing.T) {
		dir := t.TempDir()
		now := time.Now()
		writeNativeSRSCollectFixture(t, dir, "a.srs", []byte("replacement"), now)
		writeNativeSRSCollectFixture(t, dir, "z", []byte("inaccessible"), now)
		mustNativeSRSCollectFixture(t, os.Chmod(dir, 0o400))
		t.Cleanup(func() { mustNativeSRSCollectFixture(t, os.Chmod(dir, 0o700)) })
		// ReadDir can stat entries eagerly when the filesystem does not supply their types.
		entries, err := os.ReadDir(dir)
		if errors.Is(err, os.ErrPermission) {
			t.Skipf("fixture cannot enumerate entries without search permission: %v", err)
		}
		mustNativeSRSCollectFixture(t, err)
		require.Len(t, entries, 2, "fixture entries = %v; want a.srs and z", entries)
		require.Equal(t, "a.srs", entries[0].Name(), "fixture entries = %v", entries)
		require.Equal(t, "z", entries[1].Name(), "fixture entries = %v", entries)
		metadataReadable := false
		for _, entry := range entries {
			if _, err := entry.Info(); err == nil {
				metadataReadable = true
			} else {
				require.ErrorIs(t, err, os.ErrPermission, "fixture stat %s", entry.Name())
			}
		}
		if metadataReadable {
			t.Skip("fixture does not deny stat on both entries")
		}
		check(t, dir, "a", os.ErrPermission, "lstat", "z")
	})
	t.Run("first removal error wins in name order", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("requires directory permissions to deny removal")
		}
		dir := t.TempDir()
		old := time.Now().Add(-25 * time.Hour)
		writeNativeSRSCollectFixture(t, dir, ".stage-z", []byte("second"), old)
		writeNativeSRSCollectFixture(t, dir, ".stage-a", []byte("first"), old)
		writeNativeSRSCollectFixture(t, dir, ".stage-0", []byte("fresh bytes"), time.Now())
		mustNativeSRSCollectFixture(t, os.Chmod(dir, 0o500))
		t.Cleanup(func() { mustNativeSRSCollectFixture(t, os.Chmod(dir, 0o700)) })
		check(t, dir, "", os.ErrPermission, "remove", ".stage-a")
	})
}

func TestNativeSRSStageReplacesWithinQuota(t *testing.T) {
	dir := t.TempDir()
	d := &Daemon{geoRuntime: geoRuntime{nativeSRSDir: dir}}
	data := nativeSRSFixture(t, "synthetic.example")
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	name := digest + ".srs"
	garbage := []byte("corrupt local blob")
	old := time.Now().Add(-25 * time.Hour)
	writeNativeSRSCollectFixture(t, dir, name, garbage, old)
	filler := filepath.Join(dir, "foreign-bytes")
	writeNativeSRSCollectFixture(t, dir, "foreign-bytes", nil, old)
	available := int64((64 << 20) - len(data))
	mustNativeSRSCollectFixture(t, os.Truncate(filler, available))
	got, err := d.StageNativeSRS(t.Context(), data)
	require.NoError(t, err, "replace at exact quota")
	require.Equal(t, digest, got, "replace at exact quota")
	raw, err := os.ReadFile(filepath.Join(dir, name))
	require.NoError(t, err, "replacement not published")
	require.Equal(t, data, raw, "replacement not published")

	writeNativeSRSCollectFixture(t, dir, name, garbage, old)
	mustNativeSRSCollectFixture(t, os.Truncate(filler, available+1))
	got, err = d.StageNativeSRS(t.Context(), data)
	assert.Empty(t, got, "replace one byte over quota")
	assert.ErrorContains(t, err, "storage limit", "replace one byte over quota")
	raw, err = os.ReadFile(filepath.Join(dir, name))
	assert.NoError(t, err, "rejected replacement read")
	assert.Equal(t, garbage, raw, "rejected replacement changed existing bytes")
}

func writeNativeSRSCollectFixture(t *testing.T, dir, name string, data []byte, when time.Time) {
	t.Helper()
	path := filepath.Join(dir, name)
	mustNativeSRSCollectFixture(t, os.WriteFile(path, data, 0o600))
	mustNativeSRSCollectFixture(t, os.Chtimes(path, when, when))
}

func mustNativeSRSCollectFixture(t *testing.T, err error) {
	t.Helper()
	require.NoError(t, err)
}

func TestNativeSRSFetchRejectsBeforeDownload(t *testing.T) {
	// A relative path has no scheme or host and cannot start a download.
	const relativeURL = "fixture.srs"
	d := &Daemon{}
	digest, err := d.FetchNativeSRS(t.Context(), relativeURL)
	require.Empty(t, digest, "fetch while starting")
	require.ErrorIs(t, err, ErrConfigStarting, "fetch while starting")

	d.cfg = &model.Config{}
	digest, err = d.FetchNativeSRS(t.Context(), relativeURL)
	var diagnostic NativeSRSDiagnostic
	const want = "native SRS URL must be an absolute HTTPS URL without credentials"
	require.Empty(t, digest, "fetch with relative URL")
	require.ErrorAs(t, err, &diagnostic, "fetch with relative URL")
	require.Equal(t, want, diagnostic.Error(), "fetch with relative URL")
}

func TestNativeSRSRuleCountPruningAtLimit(t *testing.T) {
	active := strings.Repeat("a", 64)
	d := &Daemon{
		cfg: &model.Config{NativeRuleSets: []model.NativeRuleSet{
			{ID: "active", Name: "Active", Digest: active},
		}},
		geoRuntime: geoRuntime{
			nativeSRSDir:        t.TempDir(),
			nativeSRSRuleCounts: nativeSRSPruneCache(2*model.MaxNativeRuleSets - 2),
		},
	}
	d.nativeSRSRuleCounts[active] = 2
	wantAtLimit := maps.Clone(d.nativeSRSRuleCounts)

	older, err := d.StageNativeSRS(t.Context(), nativeSRSFixture(t, "first.example", "second.example", "third.example"))
	require.NoError(t, err)
	wantAtLimit[older] = 3
	assert.Equal(t, wantAtLimit, d.nativeSRSRuleCounts, "staging at the limit changed cached counts")

	newest, err := d.StageNativeSRS(t.Context(), nativeSRSFixture(t, "newest.example"))
	require.NoError(t, err)
	assert.Equal(t, map[string]int{active: 2, newest: 1}, d.nativeSRSRuleCounts, "staging above the limit kept the wrong counts")
	// Evicting a staged count must not remove the binary from backup access.
	blob, err := d.OpenNativeSRS(older)
	require.NoError(t, err, "pruning a count removed its staged asset")
	require.NoError(t, blob.Close())
}

func TestNativeSRSRuleCountPruningAfterRejectedCandidate(t *testing.T) {
	active := strings.Repeat("a", 64)
	missing := strings.Repeat("b", 64)
	data := nativeSRSFixture(t, "draft.example", "another.example")
	valid := fmt.Sprintf("%x", sha256.Sum256(data))
	d := &Daemon{
		cfg: &model.Config{NativeRuleSets: []model.NativeRuleSet{
			{ID: "active", Name: "Active", Digest: active},
		}},
		interceptionRuntime: interceptionRuntime{planOn: true},
		geoRuntime: geoRuntime{
			nativeSRSDir:        t.TempDir(),
			nativeSRSRuleCounts: nativeSRSPruneCache(2 * model.MaxNativeRuleSets),
		},
	}
	d.nativeSRSRuleCounts[active] = 1
	d.nativeSRSRuleCounts[missing] = 0
	require.NoError(t, os.WriteFile(model.NativeRuleSetPath(d.nativeSRSDir, valid), data, 0o600))
	draft := &model.Config{NativeRuleSets: []model.NativeRuleSet{
		{ID: "valid", Name: "Valid", Digest: valid},
		{ID: "missing", Name: "Missing", Digest: missing},
	}}

	d.mu.Lock()
	err := d.checkNativeSRS(draft)
	d.mu.Unlock()
	require.ErrorIs(t, err, ErrNativeSRSMissing, "candidate with a missing asset")
	// The draft count is not exposed by status until activation. Check the
	// cache to distinguish retained counts from absent or zero-value entries.
	assert.Equal(t, map[string]int{active: 1, valid: 2}, d.nativeSRSRuleCounts, "candidate pruning kept the wrong counts")
	status := d.NativeSRSStatuses()
	if assert.Len(t, status, 1, "candidate pruning changed the active rule-count status: %+v", status) {
		assert.Equal(t, active, status[0].ActiveDigest, "candidate pruning changed the active rule-count status: %+v", status)
		assert.Equal(t, 1, status[0].ActiveRuleCount, "candidate pruning changed the active rule-count status: %+v", status)
	}
}

func nativeSRSPruneCache(unreferenced int) map[string]int {
	counts := make(map[string]int, unreferenced)
	for i := 1; i <= unreferenced; i++ {
		counts[fmt.Sprintf("%064x", i)] = i
	}
	return counts
}

func TestNativeSRSRefreshAdmissionOrder(t *testing.T) {
	d := &Daemon{
		cfg: &model.Config{NativeRuleSets: []model.NativeRuleSet{
			{ID: "upload"},
			{ID: "feed", URL: "https://127.0.0.1/feed.srs"},
		}},
		apply: applyRuntime{startupBlocked: make(chan struct{})},
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	d.nativeSRSWork.Lock()
	err := d.RefreshNativeSRS(ctx, "missing")
	d.nativeSRSWork.Unlock()
	require.ErrorIs(t, err, ErrNativeSRSBusy, "busy refresh should fail before lookup")
	for _, id := range []string{"missing", "upload"} {
		assert.ErrorIs(t, d.RefreshNativeSRS(ctx, id), ErrNativeSRSUnknown, "%s should fail unknown before recovery or cancellation", id)
	}
	require.ErrorIs(t, d.RefreshNativeSRS(ctx, "feed"), ErrNativeSRSActivationBlocked, "blocked refresh should fail recovery before cancellation")
	got := d.NativeSRSStatuses()[1]
	require.Zero(t, got.CheckedAt, "blocked refresh changed download status: %+v", got)
	require.Empty(t, got.Error, "blocked refresh changed download status: %+v", got)
}

func TestNativeSRSRefreshCanceledFeed(t *testing.T) {
	cfg := quietConfig(t)
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{})
	t.Cleanup(d.shutdown)
	old, err := d.StageNativeSRS(t.Context(), nativeSRSFixture(t, "old.example"))
	require.NoError(t, err)
	queued, err := d.StageNativeSRS(t.Context(), nativeSRSFixture(t, "queued.example"))
	require.NoError(t, err)
	cfg.NativeRuleSets = []model.NativeRuleSet{
		{ID: "feed", Name: "Feed", URL: "https://127.0.0.1/feed.srs", Digest: old},
		{ID: "other", Name: "Other", URL: "https://127.0.0.1/other.srs", Digest: old},
	}
	cfg.Groups = []model.Group{{Name: "Routes", Target: model.TargetDirect, NativeRuleSets: []string{"feed"}}}
	require.NoError(t, d.Apply(t.Context(), cfg))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, d.RefreshNativeSRS(ctx, "other"), context.Canceled, "other source check")
	other := d.NativeSRSStatuses()[1]
	require.NotZero(t, other.CheckedAt, "other source did not report its failed check: %+v", other)
	require.Equal(t, context.Canceled.Error(), other.Error, "other source did not report its failed check: %+v", other)

	d.mu.Lock()
	state := d.nativeSRSState["feed"]
	state.PendingDigest = queued
	d.nativeSRSState["feed"] = state
	d.mu.Unlock()
	require.ErrorIs(t, d.RefreshNativeSRS(ctx, "feed"), context.Canceled, "forced fetch with pending bytes")
	statuses := d.NativeSRSStatuses()
	gotOther := statuses[1]
	require.Equal(t, "other", gotOther.ID, "refreshing feed changed the other source's published status: %+v, before %+v", gotOther, other)
	require.Equal(t, other.CheckedAt, gotOther.CheckedAt, "refreshing feed changed the other source's published status: %+v, before %+v", gotOther, other)
	require.Equal(t, other.Error, gotOther.Error, "refreshing feed changed the other source's published status: %+v, before %+v", gotOther, other)
	require.Equal(t, old, gotOther.ActiveDigest, "refreshing feed changed the other source's published status: %+v, before %+v", gotOther, other)
	checked := statuses[0]
	require.Equal(t, old, checked.ActiveDigest, "canceled fetch changed the active version: %+v", checked)
	require.Equal(t, queued, checked.PendingDigest, "canceled fetch changed the staged version: %+v", checked)
	require.Equal(t, context.Canceled.Error(), checked.Error, "canceled fetch error: %+v", checked)
	require.NotZero(t, checked.CheckedAt, "canceled fetch timestamp: %+v", checked)

	flow := holdNativeSRSRefreshTraffic(t, d)
	require.NoError(t, d.refreshNativeSRS(t.Context(), "feed", false), "retry with active traffic")
	got := d.NativeSRSStatuses()[0]
	require.Equal(t, queued, got.PendingDigest, "traffic did not defer the staged feed: %+v", got)
	require.Equal(t, old, got.ActiveDigest, "traffic did not defer the staged feed: %+v", got)
	require.Equal(t, checked.CheckedAt, got.CheckedAt, "traffic rechecked the staged feed: %+v", got)
	require.Empty(t, got.Error, "traffic left stale error on deferred feed: %+v", got)
	require.NoError(t, flow.Close())

	var diagnostic NativeSRSDiagnostic
	err = d.refreshNativeSRS(ctx, "feed", false)
	require.ErrorAs(t, err, &diagnostic, "canceled pending activation want safe activation diagnostic")
	require.NotErrorIs(t, err, context.Canceled, "canceled pending activation want safe activation diagnostic")
	got = d.NativeSRSStatuses()[0]
	require.Equal(t, old, got.ActiveDigest, "failed activation changed active digest: %+v", got)
	require.Empty(t, got.PendingDigest, "failed activation did not clear the candidate: %+v", got)
	require.Equal(t, diagnostic.Error(), got.Error, "failed activation error: %+v", got)
	require.Equal(t, checked.CheckedAt, got.CheckedAt, "failed activation rechecked: %+v", got)
	require.Equal(t, cfg.Revision, d.Config().Revision, "canceled refresh committed a new revision")
	// Deferring already downloaded raw bytes must not erase the earlier
	// failure. The failed activation makes this the second retry interval.
	state = nativeSRSRefreshStateForSchedule(d, "feed")
	at := time.Unix(got.CheckedAt, 0)
	require.False(t, nativeSRSRefreshDue(at.Add(30*time.Second), state), "deferral discarded the raw source's preceding failure: expected a one-minute backoff")
	require.True(t, nativeSRSRefreshDue(at.Add(time.Minute), state), "deferral discarded the raw source's preceding failure: expected a one-minute backoff")
}

func TestNativeSRSRefreshGeoSiteReturnsToDailySchedule(t *testing.T) {
	const url = "https://127.0.0.1/catalog.dat"
	for _, tc := range []struct {
		name, domain string
		deferForFlow bool
	}{
		{name: "unchanged", domain: "old.example"},
		{name: "activated", domain: "new.example"},
		{name: "deferred then activated", domain: "new.example", deferForFlow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			cfg := quietConfig(t)
			cfg.GeoSiteURL = url
			d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{})
			t.Cleanup(d.shutdown)
			t.Cleanup(d.closeGeoSite)
			require.NoError(t, d.Apply(ctx, cfg))
			installNativeSRSRefreshCatalog(t, d, url, "old.example")
			old, err := d.StageGeoSite(ctx, url, []string{"github"})
			require.NoError(t, err)
			cfg.NativeRuleSets = []model.NativeRuleSet{{ID: "feed", Name: "Feed", URL: url, Digest: old, GeoSiteTags: "github"}}
			cfg.Groups = []model.Group{{Name: "Routes", Target: model.TargetDirect, NativeRuleSets: []string{"feed"}}}
			require.NoError(t, d.Apply(ctx, cfg))
			stopped, cancel := context.WithCancel(ctx)
			cancel()
			require.ErrorIs(t, d.RefreshNativeSRS(stopped, "feed"), context.Canceled, "initial check")

			installNativeSRSRefreshCatalog(t, d, url, tc.domain)
			want, err := d.StageGeoSite(ctx, url, []string{"github"})
			require.NoError(t, err)
			var flow net.Conn
			if tc.deferForFlow {
				flow = holdNativeSRSRefreshTraffic(t, d)
			}
			require.NoError(t, d.refreshNativeSRS(ctx, "feed", false))
			if flow != nil {
				pending := d.NativeSRSStatuses()[0]
				require.Equal(t, want, pending.PendingDigest, "traffic did not defer the newly verified catalog: %+v", pending)
				require.Equal(t, old, pending.ActiveDigest, "traffic did not defer the newly verified catalog: %+v", pending)
				require.NotZero(t, pending.CheckedAt, "traffic did not defer the newly verified catalog: %+v", pending)
				require.Empty(t, pending.Error, "traffic did not defer the newly verified catalog: %+v", pending)
				require.True(t, nativeSRSRefreshDue(time.Unix(pending.CheckedAt, 0), nativeSRSRefreshStateForSchedule(d, "feed")),
					"verified catalog remained in fetch backoff while activation was deferred")
				require.NoError(t, flow.Close())
				// With the DAT gone, only the previously verified SRS can be
				// activated without another download.
				d.nativeSRSWork.Lock()
				d.closeGeoSite()
				d.nativeSRSWork.Unlock()
				require.NoError(t, d.refreshNativeSRS(ctx, "feed", false), "retry without cached DAT failed")
			}
			got := d.NativeSRSStatuses()[0]
			require.Equal(t, want, got.ActiveDigest, "successful catalog check did not leave the verified digest active: %+v", got)
			require.Empty(t, got.PendingDigest, "successful catalog check left pending digest: %+v", got)
			require.Empty(t, got.Error, "successful catalog check left error: %+v", got)
			require.NotZero(t, got.CheckedAt, "successful catalog check missing timestamp: %+v", got)
			at := time.Unix(got.CheckedAt, 0)
			state := nativeSRSRefreshStateForSchedule(d, "feed")
			require.False(t, nativeSRSRefreshDue(at.Add(time.Hour), state), "successful catalog check did not resume the daily schedule")
			require.True(t, nativeSRSRefreshDue(at.Add(24*time.Hour), state), "successful catalog check did not resume the daily schedule")
		})
	}
}

func holdNativeSRSRefreshTraffic(t *testing.T, d *Daemon) net.Conn {
	t.Helper()
	inbound, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	flow := d.stats.RoutedConnection(t.Context(), inbound, adapter.InboundContext{}, nil, tagOutbound{tag: model.TargetDirect})
	t.Cleanup(func() { _ = flow.Close() })
	return flow
}

func nativeSRSRefreshStateForSchedule(d *Daemon, id string) NativeSRSStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.nativeSRSState[id]
}

func installNativeSRSRefreshCatalog(t *testing.T, d *Daemon, url, domain string) *geoSiteTestReader {
	t.Helper()
	reader := installTestGeoSite(t, d, url, map[string]string{"github": domain})
	// A paused or slow offline test should never need to fetch this fixture.
	d.nativeSRSWork.Lock()
	d.geoSite.expires = time.Date(9999, time.December, 31, 0, 0, 0, 0, time.UTC)
	d.nativeSRSWork.Unlock()
	return reader
}

func TestNativeSRSRefreshCatalogOutcomeOrder(t *testing.T) {
	for _, tc := range []struct {
		name        string
		domain      string
		supersede   bool
		cancelRead  bool
		wantErr     error
		wantPending bool
	}{
		{name: "unchanged digest before recovery", domain: "old.example"},
		{name: "fetch failure before recovery", domain: "new.example", cancelRead: true, wantErr: context.Canceled, wantPending: true},
		{name: "revision before fetch failure and recovery", domain: "new.example", supersede: true, cancelRead: true, wantErr: ErrNativeSRSUnknown, wantPending: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const url = "https://127.0.0.1/catalog.dat"
			cfg := quietConfig(t)
			cfg.GeoSiteURL = url
			d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{})
			t.Cleanup(d.shutdown)
			t.Cleanup(d.closeGeoSite)
			require.NoError(t, d.Apply(t.Context(), cfg))
			installNativeSRSRefreshCatalog(t, d, url, "old.example")
			old, err := d.StageGeoSite(t.Context(), url, []string{"github"})
			require.NoError(t, err)
			queued, err := d.StageNativeSRS(t.Context(), nativeSRSFixture(t, "queued.example"))
			require.NoError(t, err)
			cfg.NativeRuleSets = []model.NativeRuleSet{{ID: "feed", Name: "Feed", URL: url, Digest: old, GeoSiteTags: "github"}}
			cfg.Groups = []model.Group{{Name: "Original", Target: model.TargetDirect, NativeRuleSets: []string{"feed"}}}
			require.NoError(t, d.Apply(t.Context(), cfg))
			d.mu.Lock()
			state := d.nativeSRSState["feed"]
			state.PendingDigest, state.pendingGeoSiteVersion = queued, d.geoSite.generation
			d.nativeSRSState["feed"] = state
			d.mu.Unlock()
			before := d.NativeSRSStatuses()[0]
			reader := installNativeSRSRefreshCatalog(t, d, url, tc.domain)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			wantRevision := cfg.Revision
			reader.onRead = func() {
				_, err := d.PreviewGeoSite(ctx, url)
				assert.ErrorIs(t, err, ErrNativeSRSBusy, "catalog was not owned exclusively during refresh")
				if tc.supersede {
					next := d.Config()
					next.Groups[0].Name = "Edited"
					require.NoError(t, d.Apply(t.Context(), next))
					wantRevision = next.Revision
				}
				if tc.cancelRead {
					cancel()
				}
				d.mu.Lock()
				d.apply.rollbackPending = d.cfg
				d.mu.Unlock()
			}
			err = d.refreshNativeSRS(ctx, "feed", false)
			d.mu.Lock()
			recoveryStarted := d.apply.rollbackPending != nil
			d.apply.rollbackPending = nil
			d.mu.Unlock()
			require.True(t, recoveryStarted, "catalog was not read")
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr, "refresh with interleaved recovery")
			} else {
				require.NoError(t, err, "refresh with interleaved recovery")
			}
			want := before
			got := d.NativeSRSStatuses()[0]
			if !tc.supersede {
				require.NotZero(t, got.CheckedAt, "catalog check did not publish its timestamp")
				want.CheckedAt = got.CheckedAt
				if tc.cancelRead {
					want.Error = context.Canceled.Error()
				}
			}
			if !tc.wantPending {
				want.PendingDigest = ""
			}
			require.Equal(t, want.ActiveDigest, got.ActiveDigest, "unexpected refresh status: %+v", got)
			require.Equal(t, want.PendingDigest, got.PendingDigest, "unexpected refresh status: %+v", got)
			require.Equal(t, want.CheckedAt, got.CheckedAt, "unexpected refresh status: %+v", got)
			require.Equal(t, want.Error, got.Error, "unexpected refresh status: %+v", got)
			committed := d.Config()
			require.Equal(t, wantRevision, committed.Revision, "refresh replaced the committed configuration: %+v", committed.NativeRuleSets)
			require.Equal(t, old, committed.NativeRuleSets[0].Digest, "refresh replaced the committed configuration: %+v", committed.NativeRuleSets)
			if tc.wantErr == nil {
				cached := d.geoSite.file
				require.NotNil(t, cached, "scheduled refresh evicted the cached catalog")
				cancel() // Force cache eviction without making a network request.
				require.ErrorIs(t, d.RefreshNativeSRS(ctx, "feed"), context.Canceled, "forced catalog refresh")
				require.Nil(t, d.geoSite.file, "forced refresh kept the cached catalog")
				_, err := cached.Stat()
				require.ErrorIs(t, err, os.ErrClosed, "evicted catalog file was not closed")
			}
		})
	}
}

func TestNativeSRSStageStorage(t *testing.T) {
	data := nativeSRSFixture(t, "first.example", "second.example")
	digest := fmt.Sprintf("%x", sha256.Sum256(data))

	t.Run("publish_and_retain", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "staged")
		d := &Daemon{geoRuntime: geoRuntime{nativeSRSDir: root}}
		path := filepath.Join(root, digest+".srs")
		stage := func() os.FileInfo {
			t.Helper()
			got, err := d.StageNativeSRS(t.Context(), data)
			require.NoError(t, err, "stage native SRS")
			require.Equal(t, digest, got, "stage digest")
			file, err := d.OpenNativeSRS(got)
			require.NoError(t, err)
			defer file.Close()
			raw, err := io.ReadAll(file)
			require.NoError(t, err, "backup read")
			require.Equal(t, data, raw, "backup returned unexpected bytes")
			info, err := file.Stat()
			require.NoError(t, err)
			mode := info.Mode().Perm()
			assert.Zero(t, mode&^0o600, "staged mode = %v; want mode no broader than 0600", mode)
			assert.Equal(t, 2, d.nativeSRSRuleCounts[digest], "staged rule count")
			return info
		}
		first := stage()
		info, err := os.Stat(root)
		require.NoError(t, err)
		mode := info.Mode().Perm()
		assert.Zero(t, mode&^0o700, "storage mode = %v; want mode no broader than 0700", mode)
		old := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
		require.NoError(t, os.Chtimes(path, old, old))
		// Simulate staging the same content after an in-memory cache eviction.
		delete(d.nativeSRSRuleCounts, digest)
		again := stage()
		assert.True(t, os.SameFile(first, again), "duplicate upload must extend retention without replacing the file: mtime=%v", again.ModTime())
		assert.True(t, again.ModTime().After(old), "duplicate upload must extend retention without replacing the file: mtime=%v", again.ModTime())
	})

	t.Run("validation_and_admission", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "unused")
		d := &Daemon{geoRuntime: geoRuntime{nativeSRSDir: root}, closed: true}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		var validation NativeSRSDiagnostic
		got, err := d.StageNativeSRS(ctx, []byte("not SRS"))
		assert.Empty(t, got, "invalid bytes must yield a validation diagnostic before cancellation")
		if assert.ErrorAs(t, err, &validation, "invalid bytes must yield a validation diagnostic before cancellation") {
			assert.Contains(t, validation.Error(), "SRS", "invalid bytes must yield a validation diagnostic before cancellation")
		}
		got, err = d.StageNativeSRS(ctx, data)
		assert.Empty(t, got, "canceled valid upload must return its context error")
		assert.ErrorIs(t, err, context.Canceled, "canceled valid upload must return its context error")
		got, err = d.StageNativeSRS(t.Context(), data)
		assert.Empty(t, got, "stopped daemon must reject valid upload")
		assert.ErrorIs(t, err, errDaemonStopping, "stopped daemon must reject valid upload")
		_, err = os.Stat(root)
		assert.ErrorIs(t, err, os.ErrNotExist, "rejection left staged state")
		assert.Empty(t, d.nativeSRSRuleCounts, "rejection left staged state")
	})

	t.Run("storage_errors", func(t *testing.T) {
		dir := t.TempDir()
		barrier := filepath.Join(dir, "file")
		require.NoError(t, os.WriteFile(barrier, nil, 0o600))
		d := &Daemon{geoRuntime: geoRuntime{nativeSRSDir: filepath.Join(barrier, "srs")}}
		expectError := func(want string) {
			t.Helper()
			got, err := d.StageNativeSRS(t.Context(), data)
			assert.Empty(t, got, "stage digest")
			assert.EqualError(t, err, want, "stage error")
			assert.Empty(t, d.nativeSRSRuleCounts, "failed stage cached a rule count")
		}
		expectError("cannot create native SRS storage")
		d.nativeSRSDir = dir
		require.NoError(t, os.Truncate(barrier, 64<<20)) // sparse fixture, over quota with any nonempty upload
		expectError("native SRS storage limit exceeded")
		require.NoError(t, os.Truncate(barrier, 0))
		path := filepath.Join(dir, digest+".srs")
		require.NoError(t, os.Mkdir(path, 0o700))
		expectError("cannot store native SRS file")
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		if assert.Len(t, entries, 2, "failed publication left staging files or changed the destination: %v", entries) {
			assert.Equal(t, filepath.Base(path), entries[0].Name(), "failed publication changed the destination")
			assert.True(t, entries[0].IsDir(), "failed publication changed the destination")
			assert.Equal(t, "file", entries[1].Name(), "failed publication left staging files")
		}
	})
}

// This identifier hits the local snapshot; an unexpected fetch fails URL
// validation before DNS or a socket even without the mutation sandbox.
const nativeSRSUpdatesCatalog = "fixture://catalog.invalid/geosite.dat"

func TestNativeSRSUpdatesSchedulesSources(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, warnings, _ := nativeSRSUpdatesFixture(t,
			"old", "missing", "replaced", "raw-pending", "young", "already-checked", "upload", "catalog-pending", "catalog-backoff")
		start := time.Now()
		sources := d.cfg.NativeRuleSets
		sources[3].GeoSiteTags = "" // Already downloaded raw SRS, with no change in digest.
		sources[6].URL, sources[6].GeoSiteTags = "", ""
		for i, age := range map[int]time.Duration{0: 24 * time.Hour, 2: 25 * time.Hour, 4: 24*time.Hour - time.Minute, 5: 25 * time.Hour} {
			path := model.NativeRuleSetPath(d.nativeSRSDir, sources[i].Digest)
			require.NoError(t, os.WriteFile(path, nil, 0o600))
			mtime := start.Add(-age)
			require.NoError(t, os.Chtimes(path, mtime, mtime))
		}
		replaced := sources[2]
		replaced.Name = "Previous generation"
		d.nativeSRSState["replaced"] = NativeSRSStatus{source: replaced, CheckedAt: start.Unix()}
		// A failed raw source can retry its unchanged pending blob immediately.
		// A cached GeoSite candidate is also immediate unless the check failed.
		for i, failures := range map[int]int{3: 1, 7: 0, 8: 1} {
			source := sources[i]
			d.nativeSRSState[source.ID] = NativeSRSStatus{
				source: source, ID: source.ID, PendingDigest: source.Digest, CheckedAt: start.Unix(),
				failures: failures, pendingGeoSiteVersion: d.geoSite.generation,
			}
		}
		d.nativeSRSState["already-checked"] = NativeSRSStatus{source: sources[5], ID: "already-checked", CheckedAt: start.Unix()}

		cancel, stopped := startNativeSRSUpdatesTest(t, d)
		defer func() { cancel(); <-stopped }()
		synctest.Wait()
		wantNativeSRSUpdateWarnings(t, warnings, "old", "missing", "replaced")
		wantNativeSRSUpdateCheck(t, d, "old", start.Unix())
		for _, id := range []string{"raw-pending", "catalog-pending"} {
			pending := wantNativeSRSUpdateCheck(t, d, id, start.Unix())
			require.Empty(t, pending.PendingDigest, "cached unchanged SRS was not accepted immediately: %+v", pending)
			require.Empty(t, pending.Error, "cached unchanged SRS was not accepted immediately: %+v", pending)
		}
		backoff := wantNativeSRSUpdateCheck(t, d, "catalog-backoff", start.Unix())
		require.NotEmpty(t, backoff.PendingDigest, "failed GeoSite check did not keep its pending digest until the next eligible tick: %+v", backoff)
		require.Empty(t, backoff.Error, "failed GeoSite check did not keep its pending digest until the next eligible tick: %+v", backoff)
		wantNativeSRSUpdateCheck(t, d, "young", 0)
		wantNativeSRSUpdateCheck(t, d, "upload", 0)

		time.Sleep(time.Minute - time.Nanosecond)
		synctest.Wait()
		wantNativeSRSUpdateWarnings(t, warnings)
		wantNativeSRSUpdateCheck(t, d, "young", 0)

		time.Sleep(time.Nanosecond)
		synctest.Wait()
		wantNativeSRSUpdateWarnings(t, warnings, "young", "catalog-backoff")
		wantNativeSRSUpdateCheck(t, d, "young", start.Add(time.Minute).Unix())
		retried := wantNativeSRSUpdateCheck(t, d, "catalog-backoff", start.Add(time.Minute).Unix())
		require.Empty(t, retried.PendingDigest, "eligible GeoSite retry did not replace pending evidence with its current diagnostic: %+v", retried)
		require.NotEmpty(t, retried.Error, "eligible GeoSite retry did not replace pending evidence with its current diagnostic: %+v", retried)
		wantNativeSRSUpdateCheck(t, d, "already-checked", start.Unix())
		wantNativeSRSUpdateCheck(t, d, "upload", 0)
	})
}

func TestNativeSRSUpdatesRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, warnings, reader := nativeSRSUpdatesFixture(t, "feed")
		source := &d.cfg.NativeRuleSets[0]
		source.GeoSiteTags = "present"
		digest, err := d.StageGeoSite(t.Context(), source.URL, []string{"present"})
		require.NoError(t, err)
		source.Digest = digest
		// The catalog is indexed and the active blob exists, but compiling
		// the catalog's records now returns a transient read error.
		at := time.Now()
		mtime := at.Add(-24 * time.Hour)
		require.NoError(t, os.Chtimes(model.NativeRuleSetPath(d.nativeSRSDir, digest), mtime, mtime))
		backing := reader.ReaderAt
		reader.ReaderAt = brokenNativeSRSUpdatesReadAt{}
		cancel, stopped := startNativeSRSUpdatesTest(t, d)
		defer func() { cancel(); <-stopped }()
		for range 3 {
			synctest.Wait()
			got := wantNativeSRSUpdateCheck(t, d, "feed", time.Now().Unix())
			require.NotEmpty(t, got.Error, "failed refresh did not publish its diagnostic: %+v", got)
			wantNativeSRSUpdateWarnings(t, warnings, "feed")
			time.Sleep(time.Minute)
		}
		// The first two retries fit the next tick; a third failure delays
		// the next attempt to two minutes without consuming a retry in between.
		synctest.Wait()
		wantNativeSRSUpdateWarnings(t, warnings)
		wantNativeSRSUpdateCheck(t, d, "feed", at.Add(2*time.Minute).Unix())
		d.nativeSRSWork.Lock()
		reader.ReaderAt = backing
		d.nativeSRSWork.Unlock()
		time.Sleep(time.Minute)
		synctest.Wait()
		got := wantNativeSRSUpdateCheck(t, d, "feed", at.Add(4*time.Minute).Unix())
		require.Empty(t, got.Error, "successful retry did not retain the active SRS and clear the failure: %+v", got)
		require.Equal(t, digest, got.ActiveDigest, "successful retry did not retain the active SRS and clear the failure: %+v", got)
		require.Empty(t, got.PendingDigest, "successful retry did not retain the active SRS and clear the failure: %+v", got)
		time.Sleep(time.Minute)
		synctest.Wait()
		wantNativeSRSUpdateWarnings(t, warnings)
		wantNativeSRSUpdateCheck(t, d, "feed", at.Add(4*time.Minute).Unix())
	})
}

func TestNativeSRSUpdatesRefreshInterleavings(t *testing.T) {
	for _, outcome := range []string{"cancel", "replaced", "rollback"} {
		t.Run(outcome, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d, warnings, reader := nativeSRSUpdatesFixture(t, "first", "next")
				d.cfg.NativeRuleSets[0].GeoSiteTags = "present"
				if outcome == "cancel" {
					reader.ReaderAt = brokenNativeSRSUpdatesReadAt{}
				}
				started, proceed := make(chan struct{}), make(chan struct{})
				reader.onRead = func() {
					close(started)
					<-proceed
				}
				cancel, stopped := startNativeSRSUpdatesTest(t, d)
				defer func() { cancel(); <-stopped }()
				tick := time.After(time.Second)
				select {
				case <-started:
				case <-tick:
					close(proceed)
					require.FailNow(t, "the first source did not begin its refresh before waiting for a tick")
				}
				func() {
					defer close(proceed)
					require.True(t, d.mu.TryLock(), "the scheduled catalog read blocked configuration access")
					switch outcome {
					case "cancel":
						cancel()
					case "replaced":
						d.cfg.Revision = "replacement"
					case "rollback":
						d.apply.rollbackPending = d.cfg
					}
					d.mu.Unlock()
					require.ErrorIs(t, d.RefreshNativeSRS(t.Context(), "next"), ErrNativeSRSBusy, "concurrent refresh during a catalog read")
				}()
				synctest.Wait()
				if outcome == "replaced" {
					wantNativeSRSUpdateWarnings(t, warnings, "next")
					wantNativeSRSUpdateCheck(t, d, "first", 0)
					wantNativeSRSUpdateCheck(t, d, "next", time.Now().Unix())
					return
				}
				wantNativeSRSUpdateWarnings(t, warnings)
				wantNativeSRSUpdateCheck(t, d, "next", 0)
				first := wantNativeSRSUpdateCheck(t, d, "first", time.Now().Unix())
				if outcome == "cancel" {
					select {
					case <-stopped:
					default:
						require.FailNow(t, "canceling the first refresh did not stop the updater")
					}
					require.NotEmpty(t, first.Error, "the in-progress failure was not retained on cancellation")
				} else {
					require.NotEmpty(t, first.PendingDigest, "late rollback did not retain the verified pending candidate: %+v", first)
					require.NotEqual(t, first.ActiveDigest, first.PendingDigest, "late rollback did not retain the verified pending candidate: %+v", first)
					require.Empty(t, first.Error, "late rollback did not retain the verified pending candidate: %+v", first)
				}
			})
		})
	}
}

func TestNativeSRSUpdatesCacheLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, warnings, _ := nativeSRSUpdatesFixture(t, "queued")
		source := &d.cfg.NativeRuleSets[0]
		source.GeoSiteTags = ""
		file := d.geoSite.file
		d.geoSite.expires = time.Now().Add(time.Minute)
		d.nativeSRSState[source.ID] = NativeSRSStatus{ID: source.ID, source: *source, CheckedAt: time.Now().Unix()}
		cancel, stopped := startNativeSRSUpdatesTest(t, d)
		defer func() { cancel(); <-stopped }()

		// Start with an unexpired catalog. Queue a staged, unchanged SRS
		// while work is busy at the tick where the catalog becomes stale.
		synctest.Wait()
		_, err := file.Stat()
		require.NoError(t, err, "unexpired catalog did not survive the first pass")
		func() {
			d.nativeSRSWork.Lock()
			defer d.nativeSRSWork.Unlock()
			d.mu.Lock()
			state := d.nativeSRSState[source.ID]
			state.PendingDigest = source.Digest
			d.nativeSRSState[source.ID] = state
			d.mu.Unlock()
			time.Sleep(time.Minute)
			synctest.Wait()
			_, err := file.Stat()
			require.NoError(t, err, "busy tick closed a borrowed catalog")
			got := d.NativeSRSStatuses()[0]
			require.NotEmpty(t, got.PendingDigest, "busy tick consumed staged SRS: %+v", got)
			wantNativeSRSUpdateWarnings(t, warnings)
		}()
		time.Sleep(time.Minute)
		synctest.Wait()
		_, err = file.Stat()
		require.ErrorIs(t, err, os.ErrClosed, "idle tick did not close the expired catalog")
		got := d.NativeSRSStatuses()[0]
		require.Empty(t, got.PendingDigest, "first idle tick did not accept the queued SRS: %+v", got)
		require.Empty(t, got.Error, "first idle tick did not accept the queued SRS: %+v", got)
	})
}

func TestNativeSRSUpdatesShutdownWaitsForWork(t *testing.T) {
	d, _, _ := nativeSRSUpdatesFixture(t)
	file := d.geoSite.file
	stop, stopped := startNativeSRSUpdatesTest(t, d)
	func() {
		d.nativeSRSWork.Lock()
		defer d.nativeSRSWork.Unlock()
		stop()
		select {
		case <-stopped:
			assert.Fail(t, "updater stopped while another operation owned the catalog")
		case <-time.After(25 * time.Millisecond):
		}
		_, err := file.Stat()
		assert.NoError(t, err, "shutdown closed the catalog before work released it")
	}()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		require.FailNow(t, "updater did not stop once catalog work released it")
	}
	_, err := file.Stat()
	require.ErrorIs(t, err, os.ErrClosed, "shutdown did not close the still-fresh catalog")
	require.True(t, d.nativeSRSWork.TryLock(), "shutdown left catalog work locked")
	d.nativeSRSWork.Unlock()
}

func TestNativeSRSUpdatesRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, warnings, _ := nativeSRSUpdatesFixture(t, "feed")
		cfg := d.cfg
		d.cfg = nil
		cancel, stopped := startNativeSRSUpdatesTest(t, d)
		defer func() { cancel(); <-stopped }()
		synctest.Wait()
		d.mu.Lock()
		d.cfg = cfg
		d.apply.startupBlocked = make(chan struct{})
		d.apply.rollbackPending = cfg
		d.mu.Unlock()
		time.Sleep(time.Minute)
		synctest.Wait()
		wantNativeSRSUpdateCheck(t, d, "feed", 0)
		d.mu.Lock()
		d.apply.startupBlocked = nil
		d.mu.Unlock()
		time.Sleep(time.Minute)
		synctest.Wait()
		wantNativeSRSUpdateCheck(t, d, "feed", 0)
		wantNativeSRSUpdateWarnings(t, warnings)
		d.mu.Lock()
		d.apply.rollbackPending = nil
		d.mu.Unlock()
		time.Sleep(time.Minute)
		synctest.Wait()
		wantNativeSRSUpdateWarnings(t, warnings, "feed")
		wantNativeSRSUpdateCheck(t, d, "feed", time.Now().Unix())
	})
}

func nativeSRSUpdatesFixture(t *testing.T, ids ...string) (*Daemon, *nativeSRSUpdatesWarnings, *geoSiteTestReader) {
	t.Helper()
	warnings := new(nativeSRSUpdatesWarnings)
	d := &Daemon{
		cfg:                 &model.Config{GeoSiteURL: nativeSRSUpdatesCatalog},
		interceptionRuntime: interceptionRuntime{planOn: true},
		geoRuntime: geoRuntime{
			nativeSRSDir:   t.TempDir(),
			nativeSRSState: make(map[string]NativeSRSStatus),
		},
		log: slog.New(slog.NewTextHandler(warnings, nil)),
	}
	for i, id := range ids {
		d.cfg.NativeRuleSets = append(d.cfg.NativeRuleSets, model.NativeRuleSet{
			ID: id, Name: id, Digest: fmt.Sprintf("%064x", i+1), URL: nativeSRSUpdatesCatalog, GeoSiteTags: "not-in-catalog",
		})
	}
	reader := installTestGeoSite(t, d, nativeSRSUpdatesCatalog, map[string]string{"present": "present.example"})
	d.geoSite.expires = time.Now().Add(10 * time.Minute)
	return d, warnings, reader
}

type brokenNativeSRSUpdatesReadAt struct{}

func (brokenNativeSRSUpdatesReadAt) ReadAt([]byte, int64) (int, error) {
	return 0, errors.New("synthetic catalog read failure")
}

func startNativeSRSUpdatesTest(t *testing.T, d *Daemon) (context.CancelFunc, <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		d.runNativeSRSUpdates(ctx)
	}()
	return cancel, stopped
}

type nativeSRSUpdatesWarnings struct {
	mu  sync.Mutex
	log bytes.Buffer
}

func (w *nativeSRSUpdatesWarnings) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.log.Write(p)
}

func wantNativeSRSUpdateWarnings(t *testing.T, warnings *nativeSRSUpdatesWarnings, ids ...string) {
	t.Helper()
	warnings.mu.Lock()
	defer warnings.mu.Unlock()
	raw := warnings.log.String()
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if _, tail, ok := strings.Cut(line, " id="); ok {
			id, _, _ := strings.Cut(tail, " ")
			got = append(got, id)
		} else if line != "" {
			require.FailNowf(t, "unexpected updater warning", "%s", line)
		}
	}
	require.Equal(t, ids, got, "updater warnings:\n%s", raw)
	warnings.log.Reset()
}

func wantNativeSRSUpdateCheck(t *testing.T, d *Daemon, id string, checkedAt int64) NativeSRSStatus {
	t.Helper()
	for _, got := range d.NativeSRSStatuses() {
		if got.ID == id {
			require.Equal(t, checkedAt, got.CheckedAt, "%s checked at: %+v", id, got)
			return got
		}
	}
	require.FailNowf(t, "missing status", "missing status for %s", id)
	return NativeSRSStatus{}
}

func TestRuleSetPublicationDiagnosticsRegression(t *testing.T) {
	const name = "rules.json"
	checkPathError := func(t *testing.T, err error, op, path string) {
		t.Helper()
		var failure *os.PathError
		require.ErrorAs(t, err, &failure, "want %q PathError for %q with a cause", op, path)
		require.Equal(t, op, failure.Op)
		require.Equal(t, path, failure.Path)
		require.NotNil(t, failure.Err)
	}

	t.Run("invalid-name-precedes-directory-open", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "missing")
		for _, invalid := range []string{"", ".", "..", "nested/rules.json", `nested\rules.json`, "nul\x00.json"} {
			err := writeFile(dir, invalid, []byte("rules"), 0o600)
			assert.ErrorIs(t, err, os.ErrInvalid, "name %q did not fail before directory open", invalid)
			assert.ErrorContains(t, err, "not a child filename", "name %q did not fail before directory open", invalid)
		}
		checkPathError(t, writeFile(dir, name, []byte("rules"), 0o600), "open rule-set directory", dir)
	})
	t.Run("identical-and-same-size-updates", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, name)
		reference := filepath.Join(dir, "private-mode-reference")
		require.NoError(t, os.WriteFile(reference, nil, 0o600))
		wantMode, err := os.Stat(reference)
		require.NoError(t, err)
		first := strings.Repeat("x", 4096) + "old"
		second := strings.Repeat("x", 4096) + "new"
		publish := func(data string) {
			t.Helper()
			require.NoError(t, writeFile(dir, name, []byte(data), 0o600), "publish rule set")
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, data, string(got))
		}
		publish(first)
		stamp := time.Unix(1_600_000_000, 0)
		require.NoError(t, os.Chtimes(path, stamp, stamp))
		before, err := os.Stat(path)
		require.NoError(t, err)
		publish(first)
		got, err := os.Stat(path)
		require.NoError(t, err)
		require.True(t, os.SameFile(before, got), "identical publication touched the watched file")
		require.True(t, got.ModTime().Equal(before.ModTime()), "identical publication changed mtime")
		publish(second)
		got, err = os.Stat(path)
		require.NoError(t, err)
		require.False(t, os.SameFile(before, got), "same-size update did not replace the watched file")
		require.Equal(t, wantMode.Mode().Perm(), got.Mode().Perm(), "replacement permissions")
		publish("")
	})
	t.Run("destination-symlink-does-not-own-target", func(t *testing.T) {
		dir := t.TempDir()
		const target = "fixture.json"
		payload := []byte("same bytes")
		targetPath, path := filepath.Join(dir, target), filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(targetPath, payload, 0o600))
		info, err := os.Stat(targetPath)
		require.NoError(t, err)
		require.NoError(t, os.Symlink(target, path))
		require.NoError(t, writeFile(dir, name, payload, 0o600))
		got, err := os.Lstat(path)
		require.NoError(t, err)
		require.True(t, got.Mode().IsRegular(), "destination was not independently published as a regular file")
		require.False(t, os.SameFile(info, got), "destination still points to target file")
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, "same bytes", string(raw))
		got, err = os.Stat(targetPath)
		require.NoError(t, err)
		require.True(t, os.SameFile(info, got), "publication changed the independently owned file")
		require.True(t, got.ModTime().Equal(info.ModTime()), "publication changed target mtime")
		raw, err = os.ReadFile(targetPath)
		require.NoError(t, err)
		require.Equal(t, "same bytes", string(raw))
	})
	t.Run("failed-publish-cleans-only-its-temp-file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, name)
		require.NoError(t, os.Mkdir(path, 0o700))
		const sibling = ".rule-set-unrelated"
		require.NoError(t, os.WriteFile(filepath.Join(dir, sibling), []byte("keep me"), 0o600))
		for range 2 {
			checkPathError(t, writeFile(dir, name, []byte("rules"), 0o600), "publish rule set", path)
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			require.Len(t, entries, 2, "failed publication left staging or removed another entry")
			require.Equal(t, sibling, entries[0].Name())
			require.Equal(t, name, entries[1].Name())
			require.True(t, entries[1].IsDir())
			got, err := os.ReadFile(filepath.Join(dir, sibling))
			require.NoError(t, err)
			require.Equal(t, "keep me", string(got), "failed publication changed unrelated contents")
		}
	})
}
