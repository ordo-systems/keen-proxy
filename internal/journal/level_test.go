package journal

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogLevelFiles(t *testing.T) {
	for _, tc := range []struct {
		level                 string
		routes, audit, system int
	}{
		{"", 1, 3, 3}, {"info", 1, 3, 3}, {"debug", 1, 3, 5},
		{"warning", 0, 2, 2}, {"error", 0, 1, 1}, {"silent", 0, 0, 0},
	} {
		t.Run(tc.level, func(t *testing.T) {
			dir := t.TempDir()
			set := NewSet(dir)
			set.SetLogLevel(tc.level)
			set[Routes].Add(Entry{Host: "example.org"})
			for _, result := range []string{"ok", "warn", "error"} {
				set[Audit].Add(Entry{Result: result})
			}
			log := slog.New(NewHandler(slog.NewTextHandler(io.Discard, nil), set[System])).With("id", 1)
			log.Debug("detail")
			log.Info("started")
			log.Warn("warning")
			ReadSingBox(strings.NewReader("DEBUG engine detail\nERROR failed\n"), set[System], nil)
			for kind, want := range map[Kind]int{Routes: tc.routes, Audit: tc.audit, System: tc.system} {
				j := set[kind]
				j.Close()
				if len(j.Find(Query{}, nil).Entries) < map[Kind]int{Routes: 1, Audit: 3, System: 3}[kind] {
					t.Errorf("%s lost live diagnostics", kind)
				}
				raw, err := os.ReadFile(filepath.Join(dir, string(kind)+".jsonl"))
				if want == 0 {
					if !os.IsNotExist(err) {
						t.Errorf("%s file created: %s (%v)", kind, raw, err)
					}
					continue
				}
				text := strings.ToLower(string(raw))
				if err != nil || strings.Count(text, "\n") != want ||
					(kind != Routes && !strings.Contains(text, `"error"`)) ||
					(tc.level == "warning" && !strings.Contains(text, `"warn"`)) {
					t.Errorf("%s: want %d records at level %q, got %s (%v)", kind, want, tc.level, raw, err)
				}
			}
		})
	}
}

func TestLogLevelSwitchDoesNotReplaySilentRepeats(t *testing.T) {
	dir := t.TempDir()
	set := NewSet(dir)
	j := set[System]
	defer j.Close()
	e := Entry{Level: "ERROR", Message: "repeated"}
	j.Add(e)
	set.SetLogLevel("silent")
	j.Add(e)
	j.Add(e)
	path := filepath.Join(dir, "system.jsonl")
	if raw, err := os.ReadFile(path); err != nil || strings.Count(string(raw), "\n") != 1 {
		t.Fatalf("silent wrote to an open file: %s (%v)", raw, err)
	}
	set.SetLogLevel("error")
	j.Add(e)
	if raw, err := os.ReadFile(path); err != nil || strings.Count(string(raw), "\n") != 2 || strings.Contains(string(raw), `"count":`) {
		t.Fatalf("new error lost or silent repeats persisted: %s (%v)", raw, err)
	}
}
