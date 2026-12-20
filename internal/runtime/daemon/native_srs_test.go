package daemon

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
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
