package daemon

import (
	"os"
	"path/filepath"
	"testing"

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
