package daemon

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDaemonDNSRuleSetDirAndLegacyCleanup(t *testing.T) {
	base := t.TempDir()
	ruleDir := filepath.Join(base, "rule-sets")
	dnsDir := filepath.Join(base, "run", "dns-rule-sets")
	require.NoError(t, os.MkdirAll(ruleDir, 0o755))

	cfg := quietConfig(t)
	cfg.Groups = []model.Group{
		{Name: "Foreign", Target: model.TargetDirect, Entries: []string{"example.org"}},
	}

	d := New(Options{
		ConfigPath:    writeSavedConfig(t, cfg),
		RuleSetDir:    ruleDir,
		DNSRuleSetDir: dnsDir,
	})
	d.cfg = cfg

	activeName := compile.DomainTag(cfg.Groups[0]) + ".json"
	staleName := compile.DomainTag(model.Group{Name: "Stale"}) + ".json"
	legacyName := compile.DomainTag(model.Group{Name: "Legacy"}) + ".json"
	keepClient := "clients-off.json"

	// Seed a legacy dns-*.json and a non-DNS file in RuleSetDir.
	require.NoError(t, os.WriteFile(filepath.Join(ruleDir, legacyName), []byte(`{}`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(ruleDir, keepClient), []byte(`{}`), 0o644))

	// writeDNSLocked must create dnsDir and write active dns-*.json there, not in ruleDir.
	d.mu.Lock()
	ok := d.writeDNSLocked()
	d.mu.Unlock()
	require.True(t, ok)
	assert.Empty(t, d.domainError)

	_, err := os.Stat(filepath.Join(dnsDir, activeName))
	require.NoError(t, err, "active DNS rule-set not written to DNSRuleSetDir")
	_, err = os.Stat(filepath.Join(ruleDir, activeName))
	require.ErrorIs(t, err, os.ErrNotExist, "active DNS rule-set must not be written to RuleSetDir")

	// Seed a stale dns-*.json in dnsDir and verify cleanDNSFilesLocked prunes both
	// stale dns-*.json in dnsDir and legacy dns-*.json in ruleDir.
	require.NoError(t, os.WriteFile(filepath.Join(dnsDir, staleName), []byte(`{}`), 0o644))

	d.mu.Lock()
	d.cleanDNSFilesLocked()
	d.mu.Unlock()

	_, err = os.Stat(filepath.Join(dnsDir, activeName))
	assert.NoError(t, err, "active DNS rule-set was unexpectedly pruned")
	_, err = os.Stat(filepath.Join(dnsDir, staleName))
	assert.ErrorIs(t, err, os.ErrNotExist, "stale DNS rule-set in DNSRuleSetDir was not pruned")
	_, err = os.Stat(filepath.Join(ruleDir, legacyName))
	assert.ErrorIs(t, err, os.ErrNotExist, "legacy DNS rule-set in RuleSetDir was not pruned")
	_, err = os.Stat(filepath.Join(ruleDir, keepClient))
	assert.NoError(t, err, "non-DNS rule-set in RuleSetDir was unexpectedly removed")
}

func TestDaemonDNSRuleSetDirSymlinkToRuleSetDirPreservesActiveFiles(t *testing.T) {
	base := t.TempDir()
	ruleDir := filepath.Join(base, "rule-sets")
	dnsDir := filepath.Join(base, "dns-rule-sets-link")
	require.NoError(t, os.MkdirAll(ruleDir, 0o755))
	require.NoError(t, os.Symlink(ruleDir, dnsDir))

	cfg := quietConfig(t)
	cfg.Groups = []model.Group{
		{Name: "Foreign", Target: model.TargetDirect, Entries: []string{"example.org"}},
	}

	d := New(Options{
		ConfigPath:    writeSavedConfig(t, cfg),
		RuleSetDir:    ruleDir,
		DNSRuleSetDir: dnsDir,
	})
	d.cfg = cfg

	activeName := compile.DomainTag(cfg.Groups[0]) + ".json"
	staleName := compile.DomainTag(model.Group{Name: "Stale"}) + ".json"
	require.NoError(t, os.WriteFile(filepath.Join(ruleDir, staleName), []byte(`{}`), 0o644))

	require.True(t, d.flushDomains())
	assert.Empty(t, d.domainError)

	_, err := os.Stat(filepath.Join(dnsDir, activeName))
	assert.NoError(t, err, "active DNS rule-set was deleted when DNSRuleSetDir symlinked to RuleSetDir")
	_, err = os.Stat(filepath.Join(ruleDir, activeName))
	assert.NoError(t, err, "active DNS rule-set missing from underlying RuleSetDir")
	_, err = os.Stat(filepath.Join(ruleDir, staleName))
	assert.ErrorIs(t, err, os.ErrNotExist, "stale DNS rule-set should still be pruned")
}

func TestDaemonDNSRuleSetDirPrunesLegacyFilesWhenNoActiveDNSGroups(t *testing.T) {
	base := t.TempDir()
	ruleDir := filepath.Join(base, "rule-sets")
	dnsDir := filepath.Join(base, "run", "dns-rule-sets")
	require.NoError(t, os.MkdirAll(ruleDir, 0o755))

	cfg := quietConfig(t)
	cfg.Groups = nil

	d := New(Options{
		ConfigPath:    writeSavedConfig(t, cfg),
		RuleSetDir:    ruleDir,
		DNSRuleSetDir: dnsDir,
	})
	d.cfg = cfg

	legacyName := compile.DomainTag(model.Group{Name: "Legacy"}) + ".json"
	keepClient := "clients-off.json"
	require.NoError(t, os.WriteFile(filepath.Join(ruleDir, legacyName), []byte(`{}`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(ruleDir, keepClient), []byte(`{}`), 0o644))

	require.True(t, d.flushDomains())
	assert.Empty(t, d.domainError)

	info, err := os.Stat(dnsDir)
	require.NoError(t, err, "DNSRuleSetDir should be created even with zero active DNS groups")
	require.True(t, info.IsDir())
	_, err = os.Stat(filepath.Join(ruleDir, legacyName))
	assert.ErrorIs(t, err, os.ErrNotExist, "legacy DNS rule-set in RuleSetDir was not pruned when no active DNS groups exist")
	_, err = os.Stat(filepath.Join(ruleDir, keepClient))
	assert.NoError(t, err, "non-DNS rule-set in RuleSetDir was unexpectedly removed")
}

func TestDaemonDNSRuleSetDirUnwritableIgnoredWithNoActiveDNSGroups(t *testing.T) {
	base := t.TempDir()
	ruleDir := filepath.Join(base, "rule-sets")
	require.NoError(t, os.MkdirAll(ruleDir, 0o755))

	// Block DNSRuleSetDir with a regular file so os.MkdirAll fails.
	blocker := filepath.Join(base, "not-a-dir")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o644))
	dnsDir := filepath.Join(blocker, "dns-rule-sets")

	cfg := quietConfig(t)
	cfg.Groups = nil

	d := New(Options{
		ConfigPath:    writeSavedConfig(t, cfg),
		RuleSetDir:    ruleDir,
		DNSRuleSetDir: dnsDir,
	})
	d.cfg = cfg

	d.mu.Lock()
	ok := d.writeDNSLocked()
	d.mu.Unlock()
	require.True(t, ok, "unwritable DNSRuleSetDir with zero active DNS groups must not fail writeDNSLocked")
	assert.Empty(t, d.Domains().Error)

	require.True(t, d.flushDomains(), "unwritable DNSRuleSetDir with zero active DNS groups must not fail flushDomains")
	assert.Empty(t, d.Domains().Error)

	// Once an active DNS group exists, unwritable DNSRuleSetDir must fail.
	cfgWithDNS := *cfg
	cfgWithDNS.Groups = []model.Group{
		{Name: "Foreign", Target: model.TargetDirect, Entries: []string{"example.org"}},
	}
	d.cfg = &cfgWithDNS
	d.mu.Lock()
	ok = d.writeDNSLocked()
	d.mu.Unlock()
	require.False(t, ok, "unwritable DNSRuleSetDir with active DNS groups must fail writeDNSLocked")
	assert.NotEmpty(t, d.Domains().Error)
}

func TestDaemonDNSRuleSetDirRecreatesMissingPublishedFile(t *testing.T) {
	base := t.TempDir()
	ruleDir := filepath.Join(base, "rule-sets")
	dnsDir := filepath.Join(base, "run", "dns-rule-sets")
	require.NoError(t, os.MkdirAll(ruleDir, 0o755))

	cfg := quietConfig(t)
	cfg.Groups = []model.Group{
		{Name: "Foreign", Target: model.TargetDirect, Entries: []string{"example.org"}},
	}

	d := New(Options{
		ConfigPath:    writeSavedConfig(t, cfg),
		RuleSetDir:    ruleDir,
		DNSRuleSetDir: dnsDir,
	})
	d.cfg = cfg

	activePath := filepath.Join(dnsDir, compile.DomainTag(cfg.Groups[0])+".json")

	d.mu.Lock()
	ok := d.writeDNSLocked()
	d.mu.Unlock()
	require.True(t, ok)
	require.FileExists(t, activePath)

	// Fast path 1: remove the published file while cfg, localDNS, revision, and
	// fingerprint remain unchanged.
	require.NoError(t, os.Remove(activePath))
	_, err := os.Stat(activePath)
	require.ErrorIs(t, err, os.ErrNotExist)

	d.mu.Lock()
	ok = d.writeDNSLocked()
	d.mu.Unlock()
	require.True(t, ok)
	assert.Empty(t, d.Domains().Error)
	require.FileExists(t, activePath, "missing published DNS rule-set file was not recreated on first fast path")

	// Fast path 2: remove the file and advance cache revision with a positive
	// answer for an unrelated domain so fingerprint stays identical while
	// PublicationState() revision actually increases.
	require.NoError(t, os.Remove(activePath))
	revBefore, _ := d.domains.PublicationState()
	d.domains.ObserveAt("unrelated.invalid", dnsAnswer("unrelated.invalid.", 300, "203.0.113.99"), "resolved", time.Now())
	revAfter, _ := d.domains.PublicationState()
	require.Greater(t, revAfter, revBefore, "unrelated positive answer must advance cache revision")

	d.mu.Lock()
	ok = d.writeDNSLocked()
	d.mu.Unlock()
	require.True(t, ok)
	assert.Empty(t, d.Domains().Error)
	require.FileExists(t, activePath, "missing published DNS rule-set file was not recreated on second fast path")
}

func TestDaemonDNSRuleSetDirCleanupWarningRateLimited(t *testing.T) {
	base := t.TempDir()
	ruleDir := filepath.Join(base, "rule-sets")
	require.NoError(t, os.MkdirAll(ruleDir, 0o755))

	blocker := filepath.Join(base, "not-a-dir")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o644))
	dnsDir := filepath.Join(blocker, "dns-rule-sets")

	cfg := quietConfig(t)
	cfg.Groups = nil

	var logs bytes.Buffer
	d := New(Options{
		ConfigPath:    writeSavedConfig(t, cfg),
		RuleSetDir:    ruleDir,
		DNSRuleSetDir: dnsDir,
		Log:           slog.New(slog.NewTextHandler(&logs, nil)),
	})
	d.cfg = cfg

	// Repeated periodic flushes while dnsDir is inaccessible must log at most
	// one warning during the cleanup cooldown window.
	require.True(t, d.flushDomains())
	firstCount := strings.Count(logs.String(), "open rule set dir for pruning")
	require.Equal(t, 1, firstCount, "first cleanup failure should log once")

	require.True(t, d.flushDomains())
	require.True(t, d.flushDomains())
	assert.Equal(t, 1, strings.Count(logs.String(), "open rule set dir for pruning"),
		"repeated flushes during cooldown must not spam cleanup warnings")

	// Once the directory becomes accessible and the cooldown expires, cleanup
	// recovers and removes stale DNS files.
	require.NoError(t, os.Remove(blocker))
	require.NoError(t, os.MkdirAll(dnsDir, 0o755))
	stale := filepath.Join(dnsDir, compile.DomainTag(model.Group{Name: "Old", Target: model.TargetDirect})+".json")
	require.NoError(t, os.WriteFile(stale, []byte(`{"version":3,"rules":[]}`), 0o644))

	d.domainMu.Lock()
	d.domainCleanRetryAt = time.Now().Add(-time.Second)
	d.domainMu.Unlock()

	require.True(t, d.flushDomains())
	_, err := os.Stat(stale)
	assert.ErrorIs(t, err, os.ErrNotExist, "cleanup should recover after cooldown expires")
}
