package journal

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/ruletags"
)

func TestFindPagesAndFilters(t *testing.T) {
	j := New(Options{Memory: 100})
	for i := 0; i < 30; i++ {
		out := "fi"
		if i%3 == 0 {
			out = "direct"
		}
		j.Add(Entry{Host: "h" + string(rune('a'+i%26)) + ".example", Outbound: out, Client: "192.168.7.10:5000" + string(rune('0'+i%10))})
	}
	p := j.Find(Query{Limit: 10}, Fields[Routes])
	if len(p.Entries) != 10 || !p.HasMore || p.Entries[0].ID != 30 {
		t.Fatalf("first page: %d entries, more=%v, first ID %d", len(p.Entries), p.HasMore, p.Entries[0].ID)
	}
	next := j.Find(Query{Limit: 10, Before: p.Entries[9].ID}, nil)
	if next.Entries[0].ID != 20 {
		t.Errorf("second page starts at %d", next.Entries[0].ID)
	}
	direct := j.Find(Query{Limit: 100, Filters: map[string]string{"outbound": "direct"}}, nil)
	if len(direct.Entries) != 10 {
		t.Errorf("direct: %d", len(direct.Entries))
	}
	// Device filters ignore the source port.
	if n := len(j.Find(Query{Limit: 100, Filters: map[string]string{"client": "192.168.7.10"}}, nil).Entries); n != 30 {
		t.Errorf("by device: %d", n)
	}
	if n := len(j.Find(Query{Limit: 100, Text: "HB.EXAMPLE"}, nil).Entries); n != 2 {
		t.Errorf("search: %d", n)
	}
	if strings.Join(p.Facets["outbound"], ",") != "direct,fi" || strings.Join(p.Facets["client"], ",") != "192.168.7.10" {
		t.Errorf("filter values: %v", p.Facets)
	}
}

func TestMemoryLimit(t *testing.T) {
	j := New(Options{Memory: 8})
	for i := 0; i < 50; i++ {
		j.Add(Entry{Message: "x"})
	}
	p := j.Find(Query{Limit: 100}, nil)
	if len(p.Entries) > 8 || p.Entries[0].ID != 50 {
		t.Errorf("in memory %d entries, latest %d", len(p.Entries), p.Entries[0].ID)
	}
}

func TestDedup(t *testing.T) {
	j := New(Options{Dedup: true})
	for i := 0; i < 5; i++ {
		j.Add(Entry{Level: "WARN", Message: "rules disappeared"})
	}
	j.Add(Entry{Level: "INFO", Message: "other"})
	p := j.Find(Query{}, nil)
	if len(p.Entries) != 2 || p.Entries[1].Count != 5 {
		t.Errorf("duplicates were not collapsed: %+v", p.Entries)
	}
}

func TestFileRotationAndReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "j", "routes.jsonl")
	j := New(Options{File: path, MaxBytes: 2000})
	for i := 0; i < 60; i++ {
		j.Add(Entry{Host: "example.com", Outbound: "fi", Rule: "group «Video»"})
	}
	j.Close()
	// Restart preserves numbering and restores entries from disk.
	j2 := New(Options{File: path, MaxBytes: 2000})
	e := j2.Add(Entry{Host: "after.restart"})
	if e.ID != 61 {
		t.Errorf("ID after restart %d", e.ID)
	}
	if got := j2.Find(Query{Limit: 1000}, nil); len(got.Entries) < 10 {
		t.Errorf("read from disk %d entries", len(got.Entries))
	}
	var buf bytes.Buffer
	if err := j2.Export(&buf, Routes, time.Now().Add(-time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "after.restart") || !strings.Contains(buf.String(), "group «Video»") {
		t.Errorf("export:\n%s", buf.String())
	}
}

func TestPersistenceRetriesAfterStorageRecovers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "journal")
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit.jsonl")
	synctest.Test(t, func(t *testing.T) {
		j := New(Options{File: path})
		defer j.Close()
		j.Add(Entry{Message: "storage unavailable"})
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute - time.Nanosecond)
		skipped := j.Add(Entry{Message: "still in backoff"})
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("journal wrote before retry deadline: %v", err)
		}
		time.Sleep(time.Nanosecond)
		saved := j.Add(Entry{Message: "storage recovered"})
		if entries := j.Find(Query{}, nil).Entries; len(entries) != 3 || entries[1].ID != skipped.ID {
			t.Fatalf("memory lost entries during backoff: %+v", entries)
		}
		if entries := New(Options{File: path}).Find(Query{}, nil).Entries; len(entries) != 1 || entries[0].ID != saved.ID {
			t.Fatalf("persisted entries after recovery: %+v", entries)
		}
	})
}

func TestPersistenceWritesWithUnreadableBackup(t *testing.T) {
	for _, tc := range []struct {
		name   string
		active string
		next   uint64
	}{
		{name: "no active file", next: 1},
		{name: "readable active file", active: `{"id":25,"message":"last active"}` + "\n", next: 26},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opt := Options{File: filepath.Join(t.TempDir(), "routes.jsonl")}
			backup := opt.File + ".1"
			const backupData = `{"id":1,"message":"old entry"}` + "\n" + `{"id":20,"message":"last backup"}` + "\n"
			held := backup + ".held"
			if err := os.WriteFile(held, []byte(backupData), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.active != "" {
				if err := os.WriteFile(opt.File, []byte(tc.active), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(backup, backup); err != nil {
				t.Fatal(err)
			}
			j := New(opt)
			defer j.Close()
			first := j.Add(Entry{Message: "first new entry"})
			second := j.Add(Entry{Message: "second new entry"})
			if err := j.Visit(func(Entry) error { return nil }); !errors.Is(err, syscall.ELOOP) {
				t.Fatalf("export did not report the unreadable backup: %v", err)
			}
			if first.ID != tc.next || second.ID != first.ID+1 {
				t.Fatalf("new IDs = %d, %d; want %d, %d", first.ID, second.ID, tc.next, tc.next+1)
			}
			j.Close()
			if target, err := os.Readlink(backup); err != nil || target != backup {
				t.Fatalf("unreadable backup changed without rotation: %q, %v", target, err)
			}
			if err := os.Rename(held, backup); err != nil {
				t.Fatal(err)
			}
			if raw, err := os.ReadFile(backup); err != nil || string(raw) != backupData {
				t.Fatalf("backup changed without rotation: %q, %v", raw, err)
			}
			restored := New(opt)
			defer restored.Close()
			page := restored.Find(Query{Limit: 1}, nil).Entries
			if len(page) != 1 || page[0].ID != second.ID || page[0].Message != second.Message {
				t.Fatalf("last append was not restored: %+v", page)
			}
			page = restored.Find(Query{Before: second.ID, Limit: 1}, nil).Entries
			if len(page) != 1 || page[0].ID != first.ID || page[0].Message != first.Message {
				t.Fatalf("previous append was not paged in order: %+v", page)
			}
			want := []string{"old entry", "last backup"}
			if tc.active != "" {
				want = append(want, "last active")
			}
			want = append(want, first.Message, second.Message)
			for _, instance := range []*Journal{j, restored} {
				var history []string
				if err := instance.Visit(func(e Entry) error {
					history = append(history, e.Message)
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				if strings.Join(history, "|") != strings.Join(want, "|") {
					t.Fatalf("merged history = %q, want %q", history, want)
				}
			}
			if fresh := restored.Add(Entry{Message: "after backup access returns"}); fresh.ID != max(20, second.ID)+1 {
				t.Fatalf("ID after restoring backup = %d, want %d", fresh.ID, max(20, second.ID)+1)
			}
		})
	}
}

func TestPersistenceWaitsForUnreadableActiveFile(t *testing.T) {
	opt := Options{File: filepath.Join(t.TempDir(), "routes.jsonl")}
	const old = `{"id":25,"message":"last active"}` + "\n"
	held := opt.File + ".held"
	if err := os.WriteFile(held, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(opt.File, opt.File); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		j := New(opt)
		defer j.Close()
		live := j.Add(Entry{Message: "in memory during outage"})
		if target, err := os.Readlink(opt.File); err != nil || target != opt.File {
			t.Fatalf("unreadable active file changed before recovery: %q, %v", target, err)
		}
		if err := os.Rename(held, opt.File); err != nil {
			t.Fatal(err)
		}
		if raw, err := os.ReadFile(opt.File); err != nil || string(raw) != old {
			t.Fatalf("journal wrote before checking active history: %q, %v", raw, err)
		}
		time.Sleep(time.Minute)
		fresh := j.Add(Entry{Message: "active recovered"})
		if fresh.ID != 26 || live.ID >= 25 {
			t.Fatalf("unexpected recovery IDs: live %d, persisted %d", live.ID, fresh.ID)
		}
		entries := New(opt).Find(Query{}, nil).Entries
		if len(entries) != 2 || entries[0].ID != fresh.ID || entries[1].ID != 25 {
			t.Fatalf("active history is out of order after recovery: %+v", entries)
		}
	})
}

func TestPersistenceKeepsOverlappingHistoryAfterFailedRescan(t *testing.T) {
	opt := Options{File: filepath.Join(t.TempDir(), "system.jsonl")}
	synctest.Test(t, func(t *testing.T) {
		j := New(opt)
		active := j.Add(Entry{Message: "active entry"})
		j.Close()
		if err := os.WriteFile(opt.File+".1", []byte("{\"id\":1,\"message\":\"backup entry\"}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		held := opt.File + ".held"
		if err := os.Rename(opt.File, held); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(opt.File, 0o700); err != nil {
			t.Fatal(err)
		}
		j.Add(Entry{Message: "cannot open active file"})
		time.Sleep(time.Minute)
		j.Add(Entry{Message: "cannot rescan active file"})
		if err := os.Remove(opt.File); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(held, opt.File); err != nil {
			t.Fatal(err)
		}
		var overlap []string
		if err := j.Visit(func(e Entry) error {
			if e.ID == active.ID {
				overlap = append(overlap, e.Message)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(overlap, "|"); got != "backup entry|active entry" {
			t.Fatalf("export lost or duplicated overlapping records: %q", got)
		}
	})
}

func TestPersistenceKeepsOverlappingHistoryWhenActiveFileReturns(t *testing.T) {
	opt := Options{File: filepath.Join(t.TempDir(), "system.jsonl")}
	if err := os.Mkdir(opt.File, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(opt.File+".1", []byte("{\"id\":1,\"message\":\"backup entry\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		j := New(opt)
		defer j.Close()
		j.Add(Entry{Message: "cannot read active file"})
		if err := os.Remove(opt.File); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(opt.File, []byte("{\"id\":1,\"message\":\"active entry\"}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		j.Add(Entry{Message: "new after recovery"})
		var overlap []string
		if err := j.Visit(func(e Entry) error {
			if e.ID == 1 {
				overlap = append(overlap, e.Message)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(overlap, "|"); got != "backup entry|active entry" {
			t.Fatalf("export lost or duplicated overlapping records: %q", got)
		}
	})
}

func TestPersistenceRetriesAfterAnAppendFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		opt := Options{File: filepath.Join(t.TempDir(), "system.jsonl"), Dedup: true}
		j := New(opt)
		defer j.Close()
		old := j.Add(Entry{Message: "saved before failure"})
		if err := j.file.Close(); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(opt.File)
		if err != nil {
			t.Fatal(err)
		}
		// Fail the next append without changing the saved history.
		j.file = f
		live := j.Add(Entry{Message: "append failed"})
		time.Sleep(time.Minute)
		repeat := j.Add(Entry{Message: live.Message})
		if repeat.ID != live.ID || repeat.Count != 2 {
			t.Fatalf("failed append changed the live repeat: %+v", repeat)
		}
		entries := New(opt).Find(Query{}, nil).Entries
		if len(entries) != 2 || entries[0].ID != live.ID || entries[0].Count != 2 || entries[1].ID != old.ID {
			t.Fatalf("saved history after append recovery: %+v", entries)
		}
	})
}

func TestPersistenceKeepsOldHistoryWhenStorageReturns(t *testing.T) {
	for _, tc := range []struct {
		name       string
		active     string
		last       uint64
		failOnOpen bool
	}{
		{name: "backup only", last: 20},
		{name: "active and backup", active: `{"id":25,"message":"last active"}` + "\n", last: 25},
		{name: "history visible after a failed open", active: `{"id":25,"message":"last active"}` + "\n", last: 25, failOnOpen: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			hidden := filepath.Join(dir, "retained")
			if err := os.Mkdir(hidden, 0o700); err != nil {
				t.Fatal(err)
			}
			const name = "system.jsonl"
			backup := `{"id":1,"message":"old entry"}` + "\n" + `{"id":20,"message":"last backup"}` + "\n"
			if err := os.WriteFile(filepath.Join(hidden, name+".1"), []byte(backup), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.active != "" {
				if err := os.WriteFile(filepath.Join(hidden, name), []byte(tc.active), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			unavailable := filepath.Join(dir, "journal")
			if !tc.failOnOpen {
				if err := os.WriteFile(unavailable, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			synctest.Test(t, func(t *testing.T) {
				opt := Options{File: filepath.Join(unavailable, name), Dedup: true}
				j := New(opt)
				defer j.Close()
				if tc.failOnOpen {
					if err := os.WriteFile(unavailable, nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				ch, cancel := j.Subscribe()
				defer cancel()
				live := j.Add(Entry{Message: "live during outage"})
				if err := os.Remove(unavailable); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(hidden, unavailable); err != nil {
					t.Fatal(err)
				}
				time.Sleep(time.Minute)
				repeat := j.Add(Entry{Message: live.Message})
				fresh := j.Add(Entry{Message: "new after recovery"})
				if first, update := <-ch, <-ch; first.ID != live.ID || update.ID != live.ID || update.Count != 2 || repeat.ID != live.ID || fresh.ID != tc.last+1 {
					t.Fatalf("recovery changed a published ID or reused a disk ID: %+v %+v %+v", first, update, fresh)
				}
				var history []string
				if err := j.Visit(func(e Entry) error {
					history = append(history, e.Message)
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				want := []string{"old entry", live.Message, "last backup"}
				if tc.active != "" {
					want = append(want, "last active")
				}
				want = append(want, fresh.Message)
				if strings.Join(history, "|") != strings.Join(want, "|") {
					t.Fatalf("merged history = %q, want %q", history, want)
				}
				entries := New(opt).Find(Query{}, nil).Entries
				if len(entries) != len(want)-1 || entries[0].ID != fresh.ID || entries[1].ID != tc.last || entries[len(entries)-1].Message != "old entry" {
					t.Fatalf("restored history is out of order or a conflicting repeat reached disk: %+v", entries)
				}
			})
		})
	}
}

func TestPersistenceRescansAfterOversizedRetry(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "journal")
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		opt := Options{File: filepath.Join(dir, "system.jsonl"), MaxBytes: 512}
		j := New(opt)
		defer j.Close()
		j.Add(Entry{Message: "live during outage"})
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		j.Add(Entry{Message: strings.Repeat("x", 512)})
		if err := os.WriteFile(opt.File, []byte("{\"id\":25,\"message\":\"old entry\"}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		fresh := j.Add(Entry{Message: "new after recovery"})
		entries := New(opt).Find(Query{}, nil).Entries
		if fresh.ID != 26 || len(entries) != 2 || entries[0].ID != 26 || entries[1].ID != 25 {
			t.Fatalf("recovered history is out of order: %+v", entries)
		}
	})
}

func TestFailedRotationKeepsFileBoundedAndMemoryLive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "system.jsonl")
	if err := os.Mkdir(path+".1", 0o700); err != nil {
		t.Fatal(err)
	}
	diag, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = diag
	defer func() {
		os.Stderr = stderr
		diag.Close()
	}()

	synctest.Test(t, func(t *testing.T) {
		opt := Options{File: path, MaxBytes: 240}
		j := New(opt)
		defer j.Close()
		first := j.Add(Entry{Message: strings.Repeat("a", 100)})
		ch, cancel := j.Subscribe()
		defer cancel()
		skipped := j.Add(Entry{Message: strings.Repeat("b", 100)})
		select {
		case e := <-ch:
			if e.ID != skipped.ID {
				t.Fatalf("subscriber received ID %d, want %d", e.ID, skipped.ID)
			}
		default:
			t.Fatal("rotation failure prevented delivery to subscriber")
		}
		time.Sleep(time.Minute)
		for range 10 {
			j.Add(skipped)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if int64(len(raw)) > opt.MaxBytes || bytes.Contains(raw, []byte(skipped.Message)) {
			t.Fatalf("failed rotation appended to the active file: %q", raw)
		}
		if err := os.Remove(path + ".1"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		last := j.Add(Entry{Message: strings.Repeat("c", 100)})
		if entries := New(opt).Find(Query{}, nil).Entries; len(entries) != 2 || entries[0].ID != last.ID || entries[1].ID != first.ID {
			t.Fatalf("persisted entries after rotation recovered: %+v", entries)
		}
		log, err := os.ReadFile(diag.Name())
		if err != nil {
			t.Fatal(err)
		}
		if n := bytes.Count(log, []byte("journal persistence paused")); n != 1 {
			t.Fatalf("got %d warnings during one storage outage: %s", n, log)
		}
	})
}

func TestPersistenceWarningsAppearOnceInSystemMemory(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		set := NewSet(dir)
		sys := set[System]
		defer sys.Close()
		routes := set[Routes]
		defer routes.Close()
		routePath := filepath.Join(dir, "routes.jsonl")
		systemPath := filepath.Join(dir, "system.jsonl")
		if err := os.Mkdir(routePath, 0o700); err != nil {
			t.Fatal(err)
		}
		routes.Add(Entry{Host: "example.com"})
		// If the route warning went through persistence, system.jsonl now
		// exists as a file and cannot be blocked by this directory.
		if err := os.Mkdir(systemPath, 0o700); err != nil {
			t.Fatal(err)
		}
		sys.Add(Entry{Message: "system write fails too"})
		time.Sleep(time.Minute)
		routes.Add(Entry{Host: "example.net"})
		pending := sys.Add(Entry{Message: "system retry still fails"})
		warnings := sys.Find(Query{Text: "journal persistence paused"}, nil).Entries
		if len(warnings) != 2 || !strings.Contains(warnings[0].Message, systemPath) || !strings.Contains(warnings[1].Message, routePath) {
			t.Fatalf("expected one warning for each failed journal: %+v", warnings)
		}
		if err := os.Remove(systemPath); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		ch, cancel := sys.Subscribe()
		defer cancel()
		// A busy System journal can repeat the last message throughout an outage.
		saved := sys.Add(Entry{Message: pending.Message})
		if update := <-ch; saved.ID != pending.ID || saved.Count != 2 || update.ID != saved.ID || update.Count != 2 {
			t.Fatalf("retry replaced the repeated System entry: %+v %+v", saved, update)
		}
		if entries := New(Options{File: systemPath}).Find(Query{}, nil).Entries; len(entries) != 1 || entries[0].ID != saved.ID || entries[0].Count != 2 {
			t.Fatalf("system warnings persisted or blocked recovery: %+v", entries)
		}
		sys.Close()
		if err := os.Remove(systemPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(systemPath, 0o700); err != nil {
			t.Fatal(err)
		}
		sys.Add(Entry{Message: "new storage outage"})
		if warnings := sys.Find(Query{Text: "journal persistence paused"}, nil).Entries; len(warnings) != 3 || !strings.Contains(warnings[0].Message, systemPath) {
			t.Fatalf("new outage was not reported after recovery: %+v", warnings)
		}
	})
}

func TestPersistenceSkipsOversizedEntriesAndRecoversFromPartialLine(t *testing.T) {
	opt := Options{File: filepath.Join(t.TempDir(), "audit.jsonl"), MaxBytes: 200}
	if err := os.WriteFile(opt.File, []byte(`{"id":`), 0o600); err != nil {
		t.Fatal(err)
	}
	j := New(opt)
	defer j.Close()
	large := j.Add(Entry{Message: strings.Repeat("x", 300)})
	normal := j.Add(Entry{Message: "fits"})
	if entries := j.Find(Query{}, nil).Entries; len(entries) != 2 || entries[1].ID != large.ID {
		t.Fatalf("oversized entry not retained in memory: %+v", entries)
	}
	if entries := New(opt).Find(Query{}, nil).Entries; len(entries) != 1 || entries[0].ID != normal.ID {
		t.Fatalf("persisted entries after partial line and oversized entry: %+v", entries)
	}
}

func TestPersistenceKeepsOversizedRepeatsDeduplicatedAfterBackoff(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "journal")
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		opt := Options{File: filepath.Join(dir, "system.jsonl"), Memory: 4, MaxBytes: 200, Dedup: true}
		j := New(opt)
		defer j.Close()
		old := j.Add(Entry{Message: "older message"})
		large := j.Add(Entry{Message: strings.Repeat("x", 300)})
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		for range 20 {
			j.Add(Entry{Message: large.Message})
		}
		if entries := j.Find(Query{}, nil).Entries; len(entries) != 2 || entries[0].ID != large.ID || entries[0].Count != 21 || entries[1].ID != old.ID {
			t.Fatalf("oversized repeats displaced history or changed ID: %+v", entries)
		}
		saved := j.Add(Entry{Message: "fits"})
		if entries := New(opt).Find(Query{}, nil).Entries; len(entries) != 1 || entries[0].ID != saved.ID {
			t.Fatalf("persisted entries after oversized repeats: %+v", entries)
		}
	})
}

func TestSubscribe(t *testing.T) {
	j := New(Options{})
	ch, cancel := j.Subscribe()
	defer cancel()
	j.Add(Entry{Message: "hello"})
	select {
	case e := <-ch:
		if e.Message != "hello" {
			t.Errorf("%+v", e)
		}
	case <-time.After(time.Second):
		t.Fatal("entry was not received")
	}
}

const rulesYAML = `
lan: {interface: br0}
dns: {upstreams: ["1.1.1.1"]}
connections:
  - {id: fi, type: link, link: "socks5://user:s3cr3tpass@203.0.113.9:1080"}
groups:
  - {name: Video, target: fi, entries: [youtube.com]}
  - {name: Steam direct, target: direct, entries: [steampowered.com]}
  - {name: All except Russia, target: fi, countries: [RU], except: true}
  - {name: Blocked, target: fi, categories: [ru-blocked]}
geoip: {databases: [{id: runetfreedom-ru, enabled: true}]}
networks:
  - {name: Home, cidr: 192.168.7.0/24, mode: split}
  - {name: Guests, cidr: 10.1.30.0/24, mode: "off"}
`

func TestDescribeRule(t *testing.T) {
	cfg, err := model.Parse([]byte(strings.Replace(rulesYAML, "name: All except Russia", `name: "All except Russia"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string]string{
		"":                   "no rule matched — direct",
		"ip_is_private=true": "private address — always direct",
		"source_ip_cidr=192.168.7.0/24 rule_set=group-1":                "network «Home»: group «Steam direct»",
		"source_ip_cidr=192.168.7.0/24 && !(rule_set=geoip-ru)":         "network «Home»: group «All except Russia» (all except RU)",
		"source_ip_cidr=192.168.7.0/24 rule_set=geocat-ru-blocked":      "network «Home»: group «Blocked» (categories RU-BLOCKED)",
		"rule_set=clients-split && rule_set=group-0":                    "device: group «Video»",
		"rule_set=clients-split":                                        "device: no group matched — direct",
		"rule_set=clients-off":                                          "device excluded",
		"rule_set=clients-full-fi":                                      "device in full tunnel",
		"source_ip_cidr=192.168.7.0/24":                                 "network «Home»: no group matched — direct",
		"source_ip_cidr=10.1.30.0/24":                                   "network «Guests» excluded",
		"source_ip_cidr=[10.1.30.0/24 192.168.7.0/24] rule_set=group-0": "network «Guests»: group «Video»",
	} {
		if got := DescribeRule(cfg, raw); got != want {
			t.Errorf("%q:\n  got %q\n  want    %q", raw, got, want)
		}
	}
}

func TestDescribeNDMSProfileRule(t *testing.T) {
	cfg := &model.Config{
		NDMSProfiles: []model.NDMSProfile{{ID: "region"}},
		Groups: []model.Group{
			{Name: "Unassigned", Countries: []string{"RU"}, Except: true},
			{Name: "Assigned", Countries: []string{"RU"}, Except: true, NDMSProfiles: []string{"region"}},
		},
	}
	classes := map[string]string{
		"bound-profile": "clients-profile-0",
		"bound-full":    "clients-full-fi",
		"bound-direct":  "clients-off",
	}
	for raw, want := range map[string]string{
		"rule_set=clients-profile-0 && !(rule_set=geoip-ru)":                      "device: group «Assigned» (all except RU)",
		"rule_set=clients-profile-0":                                              "device: no group matched — direct",
		"rule_set=bound-profile && !(rule_set=geoip-ru)":                          "device: group «Assigned» (all except RU)",
		"rule_set=bound-full":                                                     "device in full tunnel",
		"rule_set=unmapped-bound-lookalike":                                       "rule_set=unmapped-bound-lookalike",
		"rule_set=bound-direct":                                                   "device in full Direct mode",
		"rule_set=bound-direct && rule_set=group-1":                               "device in full Direct mode: group «Assigned»",
		"source_ip_cidr=192.168.7.0/24 rule_set=bound-direct":                     "device in full Direct mode",
		"source_ip_cidr=192.168.7.0/24 rule_set=bound-direct && rule_set=group-1": "device in full Direct mode: group «Assigned»",
		"source_ip_cidr=192.168.7.0/24 rule_set=group-1":                          "network 192.168.7.0/24: group «Assigned»",
	} {
		if got := DescribeRuleWithClientClasses(cfg, raw, classes); got != want {
			t.Errorf("%q: got %q; want %q", raw, got, want)
		}
	}
}

func TestDescribeNativeSRSRule(t *testing.T) {
	first := strings.Repeat("a", 64)
	second := strings.Repeat("b", 64)
	third := strings.Repeat("c", 64)
	firstTag := ruletags.NativeRuleSetTagPrefix + first
	secondTag := ruletags.NativeRuleSetTagPrefix + second
	cfg := &model.Config{
		NDMSProfiles: []model.NDMSProfile{{ID: "region"}},
		NativeRuleSets: []model.NativeRuleSet{
			{ID: "feed", Digest: first},
			{ID: "alias", Digest: first},
			{ID: "other", Digest: second},
			{ID: "third", Digest: third},
		},
		Groups: []model.Group{
			{Name: "Reversed", NativeRuleSets: []string{"other", "feed"}},
			{Name: "Partial", NativeRuleSets: []string{"feed", "third"}},
			{Name: "Duplicate", NativeRuleSets: []string{"feed", "alias"}},
			{Name: "Alias", NativeRuleSets: []string{"alias", "other"}},
			{Name: "Unassigned", NativeRuleSets: []string{"feed"}},
			{Name: "Assigned", NativeRuleSets: []string{"feed"}, NDMSProfiles: []string{"region"}},
		},
	}
	for _, tc := range []struct {
		name, rule, want string
	}{
		{"profile eligible", "rule_set=clients-profile-0 && rule_set=" + firstTag, "device: native SRS: group «Assigned»"},
		{"shared digest alias and first eligible", "rule_set=" + firstTag, "native SRS: group «Duplicate»"},
		{"reversed order", "rule_set=[" + secondTag + " " + firstTag + "]", "native SRS: group «Reversed»"},
		{"partial progress then later match", "rule_set=[" + firstTag + " " + secondTag + "]", "native SRS: group «Alias»"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := DescribeRule(cfg, tc.rule); got != tc.want {
				t.Fatalf("DescribeRule(%q) = %q, want %q", tc.rule, got, tc.want)
			}
		})
	}
}

func TestDescribeRuleGroupEligibility(t *testing.T) {
	digest := strings.Repeat("b", 64)
	srsTag := ruletags.NativeRuleSetTagPrefix + digest
	offDNS := model.Group{Name: "OffDNS", Disabled: true, Entries: []string{"off.example"}}
	blockDNS := model.Group{Name: "BlockDNS", Target: model.TargetBlock, Entries: []string{"ads.example"}, NDMSProfiles: []string{"region"}}
	unassignedDNS := model.Group{Name: "UnassignedDNS", Entries: []string{"open.example"}}
	assignedDNS := model.Group{Name: "AssignedDNS", Entries: []string{"reg.example"}, NDMSProfiles: []string{"region"}}

	cfg := &model.Config{
		NDMSProfiles:   []model.NDMSProfile{{ID: "region"}},
		NativeRuleSets: []model.NativeRuleSet{{ID: "feed", Digest: digest}},
		Groups: []model.Group{
			offDNS,
			blockDNS,
			unassignedDNS,
			assignedDNS,
			{Name: "OffSRS", Disabled: true, NativeRuleSets: []string{"feed"}},
			{Name: "BlockSRS", Target: model.TargetBlock, NativeRuleSets: []string{"feed"}},
			{Name: "UnassignedSRS", NativeRuleSets: []string{"feed"}},
			{Name: "AssignedSRS", NativeRuleSets: []string{"feed"}, NDMSProfiles: []string{"region"}},
			{Name: "SecondAssignedSRS", NativeRuleSets: []string{"feed"}, NDMSProfiles: []string{"region"}},
			{Name: "OffGeo", Disabled: true, Countries: []string{"US"}},
			{Name: "BlockGeo", Target: model.TargetBlock, Countries: []string{"US"}, NDMSProfiles: []string{"region"}},
			{Name: "UnassignedGeo", Countries: []string{"US"}},
			{Name: "AssignedGeo", Countries: []string{"US"}, NDMSProfiles: []string{"region"}},
			{Name: "SecondAssignedGeo", Countries: []string{"US"}, NDMSProfiles: []string{"region"}},
		},
	}

	offTag := ruletags.DomainTag(offDNS)
	blockTag := ruletags.DomainTag(blockDNS)
	unassignedTag := ruletags.DomainTag(unassignedDNS)
	assignedTag := ruletags.DomainTag(assignedDNS)

	for _, tc := range []struct {
		name string
		cfg  *model.Config
		rule string
		want string
	}{
		{"dns disabled skipped", cfg, "rule_set=" + offTag, "rule_set=" + offTag},
		{"dns block matched without profile", cfg, "rule_set=" + blockTag, "DNS IP fallback: group «BlockDNS»"},
		{"dns block skipped with profile", cfg, "rule_set=clients-profile-0 && rule_set=" + blockTag, "device: no group matched — direct"},
		{"dns unassigned matched without profile", cfg, "rule_set=" + unassignedTag, "DNS IP fallback: group «UnassignedDNS»"},
		{"dns unassigned skipped with profile", cfg, "rule_set=clients-profile-0 && rule_set=" + unassignedTag, "device: no group matched — direct"},
		{"dns assigned matched with profile", cfg, "rule_set=clients-profile-0 && rule_set=" + assignedTag, "device: DNS IP fallback: group «AssignedDNS»"},
		{"dns no match preserves prior what", cfg, "rule_set=group-2 && rule_set=dns-0000000000000000", "group «UnassignedDNS»"},
		{"dns nil cfg", nil, "rule_set=" + assignedTag, "rule_set=" + assignedTag},
		{"srs skips disabled and block without profile", cfg, "rule_set=" + srsTag, "native SRS: group «UnassignedSRS»"},
		{"srs first assigned match with profile", cfg, "rule_set=clients-profile-0 && rule_set=" + srsTag, "device: native SRS: group «AssignedSRS»"},
		{"srs nil cfg", nil, "rule_set=" + srsTag, "native SRS rule set"},
		{"geo skips disabled and matches block without profile", cfg, "rule_set=geoip-us", "group «BlockGeo» (countries US)"},
		{"geo skips disabled block unassigned and picks first assigned", cfg, "rule_set=clients-profile-0 && rule_set=geoip-us", "device: group «AssignedGeo» (countries US)"},
		{"geo nil cfg with profile", nil, "rule_set=clients-profile-0 && rule_set=geoip-us", "device: countries US"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := DescribeRuleWithClientClasses(tc.cfg, tc.rule, nil); got != tc.want {
				t.Fatalf("DescribeRuleWithClientClasses(%q) = %q, want %q", tc.rule, got, tc.want)
			}
		})
	}
}

func TestMasker(t *testing.T) {
	cfg, err := model.Parse([]byte(strings.Replace(rulesYAML, "name: All except Russia", `name: "All except Russia"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	mask := Masker(cfg, "panel-token-123")
	got := mask("dial socks5://user:s3cr3tpass@203.0.113.9:1080 failed; pass s3cr3tpass; token panel-token-123")
	if strings.Contains(got, "s3cr3tpass") || strings.Contains(got, "panel-token-123") {
		t.Errorf("secret remains: %s", got)
	}
}

func TestTextExportPreservesRecordBoundaries(t *testing.T) {
	const secret = "demo\r\nsecret"
	j := New(Options{})
	j.Add(Entry{Message: "value=" + secret + "\r\nnext\u2028field\u001b"})
	j.Add(Entry{Message: "second event"})

	var out bytes.Buffer
	if err := j.Export(&out, System, time.Time{}, func(line string) string {
		return strings.ReplaceAll(line, secret, "[redacted]")
	}); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "value=[redacted]") ||
		!strings.Contains(lines[1], "second event") || strings.ContainsAny(got, "\r\u2028\u001b") {
		t.Fatalf("unexpected text export: %q", got)
	}
}

func TestFindSearchMatchesDisplayedMessage(t *testing.T) {
	for _, tt := range []struct{ name, query string }{
		{"displayed fragment", "Before\uFFFDafter"},
		{"original fragment", "before\tAfter"},
		{"other separator", "before\u2028after"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			j := New(Options{Dedup: true})
			log := slog.New(NewHandler(slog.NewTextHandler(io.Discard, nil), j))
			log.Info("unrelated event")
			log.Warn("before\tafter", "id", "x")
			log.Warn("before\tafter", "id", "x")
			p := j.Find(Query{Text: tt.query}, nil)
			if len(p.Entries) != 1 || p.Entries[0].ID != 2 || p.Entries[0].Count != 2 ||
				p.Entries[0].Message != "before\uFFFDafter id=x" {
				t.Fatalf("entries = %+v, want event 2 at count 2", p.Entries)
			}
		})
	}
}

func TestFindKeepsLiteralSearchInUnchangedFields(t *testing.T) {
	for _, tt := range []struct{ name, sep string }{
		{"line feed", "\n"},
		{"tab", "\t"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			details := "iptables: line one" + tt.sep + "line two"
			j := New(Options{})
			j.Add(Entry{Action: "Firewall recovery", Details: details})
			j.Add(Entry{Action: "Firewall recovery", Details: "line one line two"})
			p := j.Find(Query{Text: "One" + tt.sep + "line"}, nil)
			if len(p.Entries) != 1 || p.Entries[0].ID != 1 || p.Entries[0].Details != details {
				t.Fatalf("entries = %+v, want audit event 1 with unchanged details", p.Entries)
			}
		})
	}
}

func TestMirroredExportRedactsBeforeJoiningLines(t *testing.T) {
	const secret = `synthetic"pass\word`
	cfg := &model.Config{Connections: []model.Connection{{Outbound: map[string]any{"password": secret}}}}
	j := New(Options{})
	log := slog.New(NewHandler(slog.NewTextHandler(io.Discard, nil), j))
	log.Warn("authentication failed", "error", "server rejected "+secret+"\nretrying\u2028later")
	log.Info("second event")

	var out bytes.Buffer
	if err := j.Export(&out, System, time.Time{}, Masker(cfg)); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "server rejected "+masked) ||
		!strings.HasSuffix(lines[1], "second event") || strings.Contains(got, "synthetic") {
		t.Fatalf("unexpected text export: %q", got)
	}
}

func TestReadSingBox(t *testing.T) {
	j := New(Options{Dedup: true})
	in := "+0300 2026-11-05 23:24:50 WARN [3881452 5.1s] outbound/fi: dial tcp: i/o timeout\n" +
		"+0300 2026-11-05 23:24:51 DEBUG skipped\n" +
		"ERROR router: rule-set geoip-ru: not found\n"
	var mirror bytes.Buffer
	ReadSingBox(strings.NewReader(in), j, &mirror)
	p := j.Find(Query{}, nil)
	if len(p.Entries) != 2 || p.Entries[1].Level != "WARN" || p.Entries[1].Message != "outbound/fi: dial tcp: i/o timeout" || p.Entries[0].Source != "sing-box" {
		t.Errorf("%+v", p.Entries)
	}
	if !strings.Contains(mirror.String(), "DEBUG") {
		t.Error("stderr lines must remain unchanged")
	}
}

func TestReadSingBoxQUICCancelFilter(t *testing.T) {
	j := New(Options{})
	const line = "+0300 2026-11-05 23:24:50 ERROR [1234 5ms] connection: connection upload closed: stream 276 canceled by remote with error code 0\n"
	var mirror bytes.Buffer
	ReadSingBox(strings.NewReader(line), j, &mirror)
	if got := j.Find(Query{}, nil).Entries; len(got) != 1 || got[0].Level != "ERROR" {
		t.Fatalf("unfiltered parsed log: %+v", got)
	}
	if got := j.Find(Query{HideQUICCancel: true}, nil).Entries; len(got) != 0 {
		t.Fatalf("filtered parsed log: %+v", got)
	}
	if got := mirror.String(); got != line {
		t.Fatalf("stderr mirror = %q", got)
	}
}

func TestJournalSearchSimpleLowercase(t *testing.T) {
	for _, tc := range []struct {
		message string
		query   string
		found   bool
	}{
		{"\u0130stanbul", "istanbul", true},
		{"istanbul", "\u0130STANBUL", true},
		{"\u039F\u03A3", "\u03BF\u03C3", true},
		{"i\u0307stanbul", "istanbul", false},
	} {
		j := New(Options{})
		j.Add(Entry{Message: tc.message})
		if got := len(j.Find(Query{Text: tc.query}, nil).Entries) != 0; got != tc.found {
			t.Errorf("message %q, query %q: found = %t, want %t", tc.message, tc.query, got, tc.found)
		}
	}
}

func TestHandler(t *testing.T) {
	j := New(Options{})
	var out bytes.Buffer
	log := slog.New(NewHandler(slog.NewTextHandler(&out, nil), j)).With("component", "dns")
	log.Debug("not logged")
	log.Warn("upstream is unavailable", "addr", "1.1.1.1:53")
	log.Handler().Handle(context.Background(), slog.NewRecord(time.Now(), slog.LevelError, "error", 0))
	p := j.Find(Query{}, nil)
	if len(p.Entries) != 2 || p.Entries[1].Message != "upstream is unavailable component=dns addr=1.1.1.1:53" || p.Entries[0].Level != "ERROR" {
		t.Errorf("%+v", p.Entries)
	}
}

func TestFindKeepsMirroredEventsOnOneLine(t *testing.T) {
	for _, tt := range []struct{ name, sep string }{
		{"line feed", "\n"},
		{"carriage return", "\r"},
		{"line separator", "\u2028"},
		{"paragraph separator", "\u2029"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			j := New(Options{})
			slog.New(NewHandler(slog.NewTextHandler(io.Discard, nil), j)).Info("before"+tt.sep+"after", "id", "x"+tt.sep+"y")
			p := j.Find(Query{}, nil)
			const want = "before\uFFFDafter id=x\uFFFDy"
			if len(p.Entries) != 1 || p.Entries[0].Message != want {
				t.Fatalf("entries = %+v, want one message %q", p.Entries, want)
			}
		})
	}
}

func TestClientFilterPreservesIPv6Identity(t *testing.T) {
	for _, value := range []string{"[2001:db8::1]:5000", "2001:db8::1", "[2001:db8::1]"} {
		e := Entry{Client: value}
		if got := e.field("client"); got != "2001:db8::1" {
			t.Fatalf("%s -> %s", value, got)
		}
	}
}

func TestMaskerRedactsAmneziaWGKeys(t *testing.T) {
	const (
		privateKey = "awg-private-key-11111111111111111111"
		psk        = "awg-preshared-key-222222222222222222"
		hpk        = "awg-header-key-333333333333333333333"
	)
	cfg := &model.Config{Connections: []model.Connection{{
		Type: model.ConnAmneziaWG,
		AmneziaWG: "[Interface]\nPrivateKey = " + privateKey + "\nHeaderProtectionKey = " + hpk +
			"\n# PrivateKey = comment-must-not-be-required\n[Peer]\nPresharedKey = " + psk + "\n",
	}}}
	got := Masker(cfg)("handshake used " + privateKey + " and " + psk + " and " + hpk)
	for _, secret := range []string{privateKey, psk, hpk} {
		if strings.Contains(got, secret) {
			t.Fatalf("journal mask left %s in %s", secret, got)
		}
	}
}

func TestMaskerRedactsHeaderProtectionKeyHex(t *testing.T) {
	const encoded = "pBNbQ3vIFMTZCbCkQtLObNUtsM9hAi+ZhlrgZbH0Xgc="
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) != 32 {
		t.Fatal(err)
	}
	lower := hex.EncodeToString(raw)
	upper := strings.ToUpper(lower)
	for _, key := range []struct{ name, value string }{{"base64", encoded}, {"hex", lower}} {
		t.Run(key.name, func(t *testing.T) {
			cases := []struct {
				name string
				conn model.Connection
			}{
				{"raw endpoint", model.Connection{Type: model.ConnSingBox, Endpoint: map[string]any{"type": "wireguard", "header_protection_key": key.value}}},
				{"native spaced", model.Connection{Type: model.ConnAmneziaWG, AmneziaWG: "[Interface]\nHeaderProtectionKey = " + key.value + "\n"}},
				{"native compact", model.Connection{Type: model.ConnAmneziaWG, AmneziaWG: "[Interface]\nHeaderProtectionKey=" + key.value + "\n"}},
				{"native mixed case and tabs", model.Connection{Type: model.ConnAmneziaWG, AmneziaWG: "[Interface]\n\tHeAdErPrOtEcTiOnKeY\t= " + key.value + " # metadata\n"}},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					cfg := &model.Config{Connections: []model.Connection{tc.conn}}
					got := Masker(cfg)("uapi header_protection_key=" + lower + " HEADER=" + upper + " conf " + key.value)
					want := "uapi header_protection_key=" + masked + " HEADER=" + masked + " conf " + masked
					if got != want {
						t.Fatalf("journal redaction = %q, want %q", got, want)
					}
				})
			}
		})
	}
}
