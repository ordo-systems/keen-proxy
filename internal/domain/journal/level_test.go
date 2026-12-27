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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLogLevelOutageAndRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "system.jsonl")
	synctest.Test(t, func(t *testing.T) {
		j := New(Options{File: path, MaxBytes: 180, Dedup: true})
		defer j.Close()
		set := Set{System: j}
		require.NoError(t, os.Mkdir(path, 0700))
		j.Add(Entry{Level: "ERROR", Message: "failed write"})
		require.NoError(t, os.Remove(path))
		set.SetLogLevel("silent")
		j.Add(Entry{Level: "ERROR", Message: "silent"})
		set.SetLogLevel("error")
		time.Sleep(59 * time.Second)
		j.Add(Entry{Level: "ERROR", Message: "during backoff"})
		_, err := os.Stat(path)
		require.ErrorIs(t, err, os.ErrNotExist, "level switch bypassed backoff")
		time.Sleep(time.Second)
		j.Add(Entry{Level: "INFO", Message: "filtered"})
		first := j.Add(Entry{Level: "ERROR", Message: strings.Repeat("a", 60)})
		_, err = os.Stat(path + ".1")
		require.ErrorIs(t, err, os.ErrNotExist, "unexpected rotation before second eligible event")
		second := j.Add(Entry{Level: "ERROR", Message: strings.Repeat("b", 60)})
		for file, want := range map[string]Entry{path + ".1": first, path: second} {
			raw, err := os.ReadFile(file)
			require.NoError(t, err, "read %s", file)
			var got Entry
			require.NoError(t, json.Unmarshal(raw, &got), "unmarshal %s: %s", file, raw)
			require.Equal(t, want.ID, got.ID, "file %s", file)
			require.Equal(t, want.Message, got.Message, "file %s", file)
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
				assert.GreaterOrEqual(t, len(j.Find(Query{}, nil).Entries), map[Kind]int{Routes: 1, Audit: 3, System: 3}[kind], "%s lost live diagnostics", kind)
				raw, err := os.ReadFile(filepath.Join(dir, string(kind)+".jsonl"))
				if want == 0 {
					assert.ErrorIs(t, err, os.ErrNotExist, "%s file created: %s", kind, raw)
					continue
				}
				if assert.NoError(t, err, "%s at level %q", kind, tc.level) {
					text := strings.ToLower(string(raw))
					assert.Equal(t, want, strings.Count(text, "\n"), "%s: record count at level %q", kind, tc.level)
					if kind != Routes {
						assert.Contains(t, text, `"error"`, "%s at level %q", kind, tc.level)
					}
					if tc.level == "warning" {
						assert.Contains(t, text, `"warn"`, "%s at level %q", kind, tc.level)
					}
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
			repeat := j.Add(e)
			require.Equal(t, first.ID, repeat.ID, "equivalent level split a repeated entry")
			require.Equal(t, 2, repeat.Count, "equivalent level split a repeated entry")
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
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(string(raw), "\n"), "silent wrote to an open file: %s", raw)
	set.SetLogLevel("error")
	j.Add(e)
	j.Flush()
	raw, err = os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, 2, strings.Count(string(raw), "\n"), "new error lost or silent repeats persisted: %s", raw)
	require.NotContains(t, string(raw), `"count":`, "silent repeats persisted: %s", raw)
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
	assert.Greater(t, active.ID, silent.ID, "first error after silent reused the old entry")
	assert.LessOrEqual(t, active.Count, 1, "first error after silent reused the old entry")
	j.AddConnectionError(source, message)
	repeat := j.Add(native)
	assert.Equal(t, active.ID, repeat.ID, "trailing companion interrupted error-level deduplication")
	assert.Equal(t, 2, repeat.Count, "trailing companion interrupted error-level deduplication")

	panel := j.Find(Query{Text: client}, Fields[System]).Entries
	const companion = "Client connection error from " + client + ": " + message
	if assert.Len(t, panel, 2, "panel lost companion diagnostics") {
		assert.Equal(t, companion, panel[0].Message)
		assert.Equal(t, companion, panel[1].Message)
	}
	raw, err := os.ReadFile(path)
	if assert.NoError(t, err, "disk should contain only the new native error") {
		var saved Entry
		if assert.NoError(t, json.Unmarshal(raw, &saved), "invalid JSONL: %s", raw) {
			assert.Equal(t, active.ID, saved.ID)
			assert.Equal(t, message, saved.Message)
			assert.LessOrEqual(t, saved.Count, 1)
		}
		assert.NotContains(t, string(raw), client)
	}
	var out strings.Builder
	require.NoError(t, j.Export(&out, System, time.Time{}, nil))
	text := out.String()
	assert.Equal(t, 2, strings.Count(text, "\n"), "export should contain both separate native counts and no companions")
	assert.Equal(t, 2, strings.Count(text, message+" (×2)\n"), "export should contain both separate native counts and no companions")
	assert.NotContains(t, text, client, "export should not contain companions")
}
