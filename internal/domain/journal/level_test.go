package journal

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestLogLevelOutageAndRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "system.jsonl")
	synctest.Test(t, func(t *testing.T) {
		j := New(Options{File: path, MaxBytes: 180, Dedup: true})
		defer j.Close()
		set := Set{System: j}
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		j.Add(Entry{Level: "ERROR", Message: "failed write"})
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		set.SetLogLevel("silent")
		j.Add(Entry{Level: "ERROR", Message: "silent"})
		set.SetLogLevel("error")
		time.Sleep(59 * time.Second)
		j.Add(Entry{Level: "ERROR", Message: "during backoff"})
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("level switch bypassed backoff: %v", err)
		}
		time.Sleep(time.Second)
		j.Add(Entry{Level: "INFO", Message: "filtered"})
		first := j.Add(Entry{Level: "ERROR", Message: strings.Repeat("a", 60)})
		if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
			t.Fatalf("unexpected rotation before second eligible event: %v", err)
		}
		second := j.Add(Entry{Level: "ERROR", Message: strings.Repeat("b", 60)})
		for file, want := range map[string]Entry{path + ".1": first, path: second} {
			raw, err := os.ReadFile(file)
			var got Entry
			if err != nil || json.Unmarshal(raw, &got) != nil || got.ID != want.ID || got.Message != want.Message {
				t.Fatalf("unexpected JSONL in %s: %s (%v)", file, raw, err)
			}
		}
	})
}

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

func TestLogLevelEquivalentSwitchKeepsDeduplication(t *testing.T) {
	for _, tc := range []struct {
		name, from, to string
	}{
		{"explicit default", "", "info"},
		{"implicit default", "info", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := New(Options{Dedup: true})
			set := Set{System: j}
			set.SetLogLevel(tc.from)
			e := Entry{Level: "INFO", Message: "repeated", Time: time.Now()}
			first := j.Add(e)
			set.SetLogLevel(tc.to)
			if repeat := j.Add(e); repeat.ID != first.ID || repeat.Count != 2 {
				t.Fatalf("equivalent level split a repeated entry: first ID %d, repeat ID %d count %d", first.ID, repeat.ID, repeat.Count)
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

func TestLogLevelSwitchWithPanelCompanions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "system.jsonl")
	j := New(Options{File: path, Dedup: true})
	defer j.Close()
	set := Set{System: j}
	const client = "192.0.2.10"
	const message = "native connection error"
	source := netip.MustParseAddr(client)
	native := Entry{Level: "ERROR", Source: "sing-box", Message: message, Time: time.Now()}

	set.SetLogLevel("silent")
	silent := j.Add(native)
	j.Add(native)
	j.AddConnectionError(source, message)
	set.SetLogLevel("error")
	active := j.Add(native)
	if active.ID <= silent.ID || active.Count > 1 {
		t.Errorf("first error after silent reused the old entry: ID %d, silent ID %d, count %d", active.ID, silent.ID, active.Count)
	}
	j.AddConnectionError(source, message)
	if repeat := j.Add(native); repeat.ID != active.ID || repeat.Count != 2 {
		t.Errorf("trailing companion interrupted error-level deduplication: ID %d, count %d", repeat.ID, repeat.Count)
	}

	panel := j.Find(Query{Text: client}, Fields[System]).Entries
	const companion = "Client connection error from " + client + ": " + message
	if len(panel) != 2 || panel[0].Message != companion || panel[1].Message != companion {
		t.Errorf("panel lost companion diagnostics: %+v", panel)
	}
	raw, err := os.ReadFile(path)
	var saved Entry
	if err != nil || json.Unmarshal(raw, &saved) != nil || saved.ID != active.ID ||
		saved.Message != message || saved.Count > 1 || strings.Contains(string(raw), client) {
		t.Errorf("disk should contain only the new native error, without a stale count: %s (%v)", raw, err)
	}
	var out strings.Builder
	if err := j.Export(&out, System, time.Time{}, nil); err != nil {
		t.Fatal(err)
	}
	if text := out.String(); strings.Count(text, "\n") != 2 ||
		strings.Count(text, message+" (×2)\n") != 2 || strings.Contains(text, client) {
		t.Errorf("export should contain both separate native counts and no companions: %s", text)
	}
}
