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
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/option"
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
	if err := srs.Write(&out, set, 2); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestNativeSRSStagingAndMissingApply(t *testing.T) {
	cfg := quietConfig(t)
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{})
	t.Cleanup(d.shutdown)
	ctx := t.Context()
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	draft := d.Config()
	draft.NativeRuleSets = []model.NativeRuleSet{{ID: "test-set", Name: "Test set", Digest: strings.Repeat("a", 64)}}
	draft.Groups = []model.Group{{Name: "Test group", Target: model.TargetDirect, NativeRuleSets: []string{"test-set"}}}
	if err := d.Apply(ctx, draft); !errors.Is(err, ErrNativeSRSMissing) {
		t.Fatalf("apply without file: %v", err)
	}
	if _, err := d.StageNativeSRS(ctx, []byte("not SRS")); err == nil {
		t.Fatal("malformed upload was accepted")
	}
	want := nativeSRSFixture(t, "fixture.example")
	digest, err := d.StageNativeSRS(ctx, want)
	if err != nil {
		t.Fatal(err)
	}
	if active := d.Config(); len(active.NativeRuleSets) != 0 || active.Revision != cfg.Revision {
		t.Fatal("staging changed the active configuration")
	}
	draft.NativeRuleSets[0].Digest = digest
	if err := d.Apply(ctx, draft); err != nil {
		t.Fatal(err)
	}
	file, err := d.OpenNativeSRS(digest)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(file)
	file.Close()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("export changed bytes: %v", err)
	}
	if err := os.WriteFile(model.NativeRuleSetPath(d.nativeSRSDir, digest), []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if file, err := d.OpenNativeSRS(digest); !errors.Is(err, ErrNativeSRSMissing) {
		if file != nil {
			file.Close()
		}
		t.Fatalf("damaged cache read: %v", err)
	}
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
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	blob := model.NativeRuleSetPath(dir, digest)
	if err := os.WriteFile(blob, data, 0o600); err != nil {
		t.Fatal(err)
	}
	start := func(d *Daemon) (<-chan struct{}, error) { return d.startLocked(ctx, d.applyLocked) }
	newDaemon := func() *Daemon { return newMemoryDaemon(t, path, &gateRunner{}) }
	t.Run("intact", func(t *testing.T) {
		d := newDaemon()
		t.Cleanup(d.shutdown)
		if blocked, err := start(d); err != nil || blocked != nil {
			t.Fatalf("cold start with intact SRS: blocked=%v err=%v", blocked != nil, err)
		}
		if got := d.NativeSRSStatuses()[0]; got.ActiveDigest != digest || got.RecoveryRequired {
			t.Fatalf("intact SRS not active: %+v", got)
		}
	})
	if err := os.Remove(blob); err != nil {
		t.Fatal(err)
	}
	d := newDaemon()
	t.Cleanup(d.shutdown)
	probe := d.readTopology
	d.readTopology = func(*model.Config) (netfilter.Topology, error) {
		return netfilter.Topology{}, errors.New("topology unavailable")
	}
	if blocked, err := start(d); err != nil || blocked == nil {
		t.Fatalf("cold start with two failures: blocked=%v err=%v", blocked != nil, err)
	}
	if got := d.NativeSRSStatuses()[0]; !got.RecoveryRequired || got.ActiveDigest != "" {
		t.Fatalf("missing SRS not reported in inactive state: %+v", got)
	}
	d.readTopology = probe
	if err := d.RetrySavedTProxy(ctx); !errors.Is(err, ErrNativeSRSMissing) {
		t.Fatalf("retry without binary: %v", err)
	}
	if staged, err := d.StageNativeSRS(ctx, data); staged != digest || err != nil {
		t.Fatalf("stage recovery SRS: digest=%q err=%v", staged, err)
	}
	if err := d.Apply(ctx, d.Config()); err != nil {
		t.Fatal(err)
	}
	if got := d.NativeSRSStatuses()[0]; got.ActiveDigest != digest || got.RecoveryRequired {
		t.Fatalf("restored SRS not active: %+v", got)
	}
}

func TestNativeSRSBackupRejectsBlobSymlink(t *testing.T) {
	cfg := quietConfig(t)
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{})
	t.Cleanup(d.shutdown)
	digest, err := d.StageNativeSRS(t.Context(), nativeSRSFixture(t, "fixture.example"))
	if err != nil {
		t.Fatal(err)
	}
	blob := model.NativeRuleSetPath(d.nativeSRSDir, digest)
	outside := filepath.Join(t.TempDir(), "backup.srs")
	if err := os.Rename(blob, outside); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, blob); err != nil {
		t.Fatal(err)
	}
	file, err := d.OpenNativeSRS(digest)
	if file != nil {
		file.Close()
	}
	if file != nil || !errors.Is(err, ErrNativeSRSMissing) {
		t.Fatalf("backup followed blob symlink: %v", err)
	}
}

func TestNativeSRSRefreshKeepsPreviousVersionForRollback(t *testing.T) {
	cfg := quietConfig(t)
	path := writeSavedConfig(t, cfg)
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	ctx := t.Context()
	old, err := d.StageNativeSRS(ctx, nativeSRSFixture(t, "old.example"))
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := d.StageNativeSRS(ctx, nativeSRSFixture(t, "new.example", "second.example"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.NativeRuleSets = []model.NativeRuleSet{{ID: "feed", Name: "Feed", URL: "https://example.com/feed.srs", Digest: old}}
	cfg.Groups = []model.Group{{Name: "Feed group", Target: model.TargetDirect, NativeRuleSets: []string{"feed"}}}
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	// Resume application of already validated bytes without reaching an HTTP host.
	state := d.nativeSRSState["feed"]
	state.PendingDigest = strings.Repeat("b", 64)
	d.nativeSRSState["feed"] = state
	if err := d.refreshNativeSRS(ctx, "feed", false); err == nil {
		t.Fatal("missing candidate was accepted")
	}
	if got := d.Config().NativeRuleSets[0].Digest; got != old {
		t.Fatalf("rejected activation changed active digest to %s", got)
	}
	state = d.nativeSRSState["feed"]
	state.PendingDigest = candidate
	d.nativeSRSState["feed"] = state
	if status := d.NativeSRSStatuses()[0]; status.ActiveDigest != old || status.ActiveRuleCount != 1 || status.PendingDigest != candidate {
		t.Fatalf("pending digest must not change active rule count: %+v", status)
	}
	d.opt.ConfigPath = t.TempDir()
	if err := d.refreshNativeSRS(ctx, "feed", false); !errors.Is(err, ErrConfigNotSaved) {
		t.Fatalf("refresh with blocked persistence: %v", err)
	}
	if status := d.NativeSRSStatuses()[0]; status.ActiveDigest != candidate || status.ActiveRuleCount != 2 || !strings.Contains(status.Error, "save is pending") {
		t.Fatalf("live unsaved version: %+v", status)
	}
	d.mu.Lock()
	d.opt.ConfigPath = path
	d.retryPersistLocked()
	d.mu.Unlock()
	if status := d.NativeSRSStatuses()[0]; status.ActiveDigest != candidate || status.Error != "" {
		t.Fatalf("live version after retry: %+v", status)
	}
	if got := d.Config().NativeRuleSets[0].Digest; got != candidate {
		t.Fatalf("active digest = %s, want %s", got, candidate)
	}
	previous, err := d.PreviousConfig()
	if err != nil || len(previous.NativeRuleSets) != 1 || previous.NativeRuleSets[0].Digest != old {
		t.Fatalf("previous configuration not retained: %v", err)
	}
	expired := time.Now().Add(-2 * nativeSRSStageLifetime)
	if err := os.Chtimes(model.NativeRuleSetPath(d.nativeSRSDir, old), expired, expired); err != nil {
		t.Fatal(err)
	}
	if _, err := d.StageNativeSRS(ctx, nativeSRSFixture(t, "another.example")); err != nil {
		t.Fatal(err)
	}
	// Reopen the prior blob with a cold metadata cache, as after restart.
	d.mu.Lock()
	clear(d.nativeSRSRuleCounts)
	d.mu.Unlock()
	if err := d.Apply(ctx, previous); err != nil {
		t.Fatalf("rollback to prior asset: %v", err)
	}
	if status := d.NativeSRSStatuses()[0]; status.ActiveDigest != old || status.ActiveRuleCount != 1 {
		t.Fatalf("rollback did not restore the matching count: %+v", status)
	}
}

func TestNativeSRSDailyScheduleAndPendingActivation(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	state := NativeSRSStatus{CheckedAt: now.Unix()}
	if nativeSRSRefreshDue(now.Add(23*time.Hour), state) || !nativeSRSRefreshDue(now.Add(24*time.Hour), state) {
		t.Fatal("daily refresh was not scheduled at 24 hours")
	}
	state.PendingDigest = strings.Repeat("a", 64)
	if !nativeSRSRefreshDue(now, state) {
		t.Fatal("pending validated data should retry activation without waiting for another download")
	}
}
