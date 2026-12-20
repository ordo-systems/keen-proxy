package daemon

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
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
	if err := d.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	out, err := compile.Compile(compile.Input{Config: d.cfg, RuleSetDir: dir})
	if err != nil {
		t.Fatal(err)
	}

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
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.publishCompiledLocked(out); err != nil {
		t.Fatal(err)
	}

	var doc struct {
		Route struct {
			Sets []struct{ Tag, Path string } `json:"rule_set"`
		}
	}
	if err := json.Unmarshal(out.SingBox, &doc); err != nil {
		t.Fatal(err)
	}
	paths := make(map[string]string, len(doc.Route.Sets))
	for _, set := range doc.Route.Sets {
		paths[set.Tag] = set.Path
	}
	seen := map[string]bool{}
	for id, ip := range map[string]string{connection: "192.0.2.1", feed: "192.0.2.2", reservedID: "192.0.2.3"} {
		path := paths["clients-full-"+id]
		name := filepath.Base(path)
		if filepath.Dir(path) != dir || name != compile.FullClientRuleSetFilename(id) || !compile.IsPrunableClientRuleSetFilename(name) {
			t.Fatalf("logical target %q does not use a generated child filename: %q", id, path)
		}
		if folded := strings.ToLower(name); seen[folded] {
			t.Fatalf("distinct targets share %q", name)
		} else {
			seen[folded] = true
		}
		if raw, err := os.ReadFile(path); err != nil || !strings.Contains(string(raw), ip+"/32") {
			t.Fatalf("engine rule set for %q lacks %s: %q, %v", id, ip, raw, err)
		}
	}
	for _, name := range []string{legacy, stale, "clients-profile-2.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("superseded rule set %q remains: %v", name, err)
		}
	}
	for _, name := range []string{ambiguous, unrelatedLegacy, "clients-profile-02.json", "clients-target-backup.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("unrelated or ambiguous file %q was not preserved: %v", name, err)
		}
	}
}

func TestRuleSetPublicationIsAtomic(t *testing.T) {
	dir := t.TempDir()
	const name, first, next = "example.json", "old contents", "new contents"
	if err := writeFile(dir, "archive/example.json", []byte(first), 0o644); !errors.Is(err, os.ErrInvalid) {
		t.Fatalf("rule-set writer accepts more than a child filename: %v", err)
	}
	if err := writeFile(dir, name, []byte(first), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	old, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	info, err := old.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFile(dir, name, []byte(first), 0o644); err != nil {
		t.Fatal(err)
	}
	if current, err := os.Stat(path); err != nil || !os.SameFile(info, current) || !info.ModTime().Equal(current.ModTime()) {
		t.Fatalf("identical publication replaced or rewrote the watched file: %v", err)
	}
	if err := writeFile(dir, name, []byte(next), 0o644); err != nil {
		t.Fatal(err)
	}
	if raw, err := io.ReadAll(old); err != nil || string(raw) != first {
		t.Fatalf("old reader observed a changed file: %q, %v", raw, err)
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != next {
		t.Fatalf("new reader did not observe the replacement: %q, %v", raw, err)
	}

	const blocked = "blocked.json"
	if err := os.Mkdir(filepath.Join(dir, blocked), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(dir, blocked, []byte(first), 0o644); err == nil {
		t.Fatal("publication unexpectedly replaced a directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 || !entries[0].IsDir() || entries[1].Name() != name {
		t.Fatalf("failed publication changed the destination or left a staged file: %v, %v", entries, err)
	}
}

// A directory at an expected filename causes a real rename error independent
// of the temporary name, platform permissions, or whether the test is root.
func blockRuleSetDestination(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
}
