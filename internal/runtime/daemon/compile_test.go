package daemon

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPublishCompiledClientRuleSetFilenames(t *testing.T) {
	dir := t.TempDir()
	d := New(Options{RuleSetDir: dir})
	const connection, feed = "Office Europe", "office europe"
	first := compile.FullClientRuleSetFilename(connection)
	reservedID := strings.TrimSuffix(first, ".json")
	d.cfg = &model.Config{
		Connections: []model.Connection{
			{ID: connection, Name: "Office proxy", Type: model.ConnLink, Link: linkA},
			{ID: reservedID, Name: "Another office proxy", Type: model.ConnLink, Link: linkB},
		},
		Subscriptions: []model.Subscription{{ID: feed, Name: "Office feed", URL: "https://provider.example/feed"}},
		Clients: []model.Client{
			{MAC: "02:00:00:00:00:01", IP: "192.0.2.1", Mode: model.ModeFull, Target: connection},
			{MAC: "02:00:00:00:00:02", IP: "192.0.2.2", Mode: model.ModeFull, Target: feed},
			{MAC: "02:00:00:00:00:03", IP: "192.0.2.3", Mode: model.ModeFull, Target: reservedID},
		},
	}
	d.cfg.Defaults()
	require.NoError(t, d.cfg.Validate())
	out, err := compile.Compile(compile.Input{Config: d.cfg, RuleSetDir: dir})
	require.NoError(t, err)

	legacy := "clients-full-" + connection + ".json"
	ambiguous := "clients-full-" + reservedID + ".json"
	stale := compile.FullClientRuleSetFilename("old office")
	const unrelatedLegacy = "clients-full-unconfigured.json"
	for name, data := range map[string][]byte{
		legacy:                       out.RuleSets[first],
		ambiguous:                    []byte("operator notes"),
		unrelatedLegacy:              out.RuleSets[first],
		stale:                        []byte("obsolete"),
		"clients-profile-2.json":     []byte("obsolete profile"),
		"clients-profile-02.json":    []byte("operator notes"),
		"clients-target-backup.json": []byte("operator notes"),
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0o600))
	}
	require.NoError(t, d.publishCompiledLocked(out))

	var doc struct {
		Route struct {
			Sets []struct{ Tag, Path string } `json:"rule_set"`
		}
	}
	require.NoError(t, json.Unmarshal(out.SingBox, &doc))
	paths := make(map[string]string, len(doc.Route.Sets))
	for _, set := range doc.Route.Sets {
		paths[set.Tag] = set.Path
	}
	seen := map[string]bool{}
	for id, ip := range map[string]string{connection: "192.0.2.1", feed: "192.0.2.2", reservedID: "192.0.2.3"} {
		path := paths["clients-full-"+id]
		name := filepath.Base(path)
		require.Equal(t, dir, filepath.Dir(path), "logical target %q does not use a generated child filename: %q", id, path)
		require.Equal(t, compile.FullClientRuleSetFilename(id), name, "logical target %q does not use a generated child filename: %q", id, path)
		require.True(t, compile.IsPrunableClientRuleSetFilename(name), "logical target %q does not use a generated child filename: %q", id, path)
		folded := strings.ToLower(name)
		require.False(t, seen[folded], "distinct targets share %q", name)
		seen[folded] = true
		raw, err := os.ReadFile(path)
		require.NoError(t, err, "engine rule set for %q lacks %s", id, ip)
		require.Contains(t, string(raw), ip+"/32", "engine rule set for %q lacks %s", id, ip)
	}
	for _, name := range []string{legacy, stale, "clients-profile-2.json"} {
		_, err := os.Stat(filepath.Join(dir, name))
		assert.ErrorIs(t, err, os.ErrNotExist, "superseded rule set %q remains", name)
	}
	for _, name := range []string{ambiguous, unrelatedLegacy, "clients-profile-02.json", "clients-target-backup.json"} {
		_, err := os.Stat(filepath.Join(dir, name))
		assert.NoError(t, err, "unrelated or ambiguous file %q was not preserved", name)
	}
}

func TestRuleSetPublicationIsAtomic(t *testing.T) {
	dir := t.TempDir()
	const name, first, next = "example.json", "old contents", "new contents"
	require.ErrorIs(t, writeFile(dir, "archive/example.json", []byte(first), 0o644), os.ErrInvalid, "rule-set writer accepts more than a child filename")
	require.NoError(t, writeFile(dir, name, []byte(first), 0o644))
	path := filepath.Join(dir, name)
	old, err := os.Open(path)
	require.NoError(t, err)
	defer old.Close()
	info, err := old.Stat()
	require.NoError(t, err)
	require.NoError(t, writeFile(dir, name, []byte(first), 0o644))
	current, err := os.Stat(path)
	require.NoError(t, err)
	require.True(t, os.SameFile(info, current), "identical publication replaced or rewrote the watched file")
	require.True(t, info.ModTime().Equal(current.ModTime()), "identical publication replaced or rewrote the watched file")
	require.NoError(t, writeFile(dir, name, []byte(next), 0o644))
	raw, err := io.ReadAll(old)
	require.NoError(t, err)
	require.Equal(t, first, string(raw), "old reader observed a changed file")
	raw, err = os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, next, string(raw), "new reader did not observe the replacement")

	const blocked = "blocked.json"
	require.NoError(t, os.Mkdir(filepath.Join(dir, blocked), 0o700))
	require.Error(t, writeFile(dir, blocked, []byte(first), 0o644), "publication unexpectedly replaced a directory")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 2, "failed publication changed the destination or left a staged file: %v", entries)
	require.True(t, entries[0].IsDir(), "failed publication changed the destination or left a staged file: %v", entries)
	require.Equal(t, name, entries[1].Name(), "failed publication changed the destination or left a staged file: %v", entries)
}

// A directory at an expected filename causes a real rename error independent
// of the temporary name, platform permissions, or whether the test is root.
func blockRuleSetDestination(t *testing.T, path string) {
	t.Helper()
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Mkdir(path, 0o700))
}
