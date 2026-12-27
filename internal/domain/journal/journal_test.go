package journal

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	require.Len(t, p.Entries, 10)
	require.True(t, p.HasMore)
	require.Equal(t, uint64(30), p.Entries[0].ID)

	next := j.Find(Query{Limit: 10, Before: p.Entries[9].ID}, nil)
	assert.Equal(t, uint64(20), next.Entries[0].ID)
	direct := j.Find(Query{Limit: 100, Filters: map[string]string{"outbound": "direct"}}, nil)
	assert.Len(t, direct.Entries, 10)
	// Device filters ignore the source port.
	assert.Len(t, j.Find(Query{Limit: 100, Filters: map[string]string{"client": "192.168.7.10"}}, nil).Entries, 30)
	assert.Len(t, j.Find(Query{Limit: 100, Text: "HB.EXAMPLE"}, nil).Entries, 2)
	assert.Equal(t, []string{"direct", "fi"}, p.Facets["outbound"])
	assert.Equal(t, []string{"192.168.7.10"}, p.Facets["client"])
}

func TestMemoryLimit(t *testing.T) {
	j := New(Options{Memory: 8})
	for i := 0; i < 50; i++ {
		j.Add(Entry{Message: "x"})
	}
	p := j.Find(Query{Limit: 100}, nil)
	assert.LessOrEqual(t, len(p.Entries), 8)
	if assert.NotEmpty(t, p.Entries) {
		assert.Equal(t, uint64(50), p.Entries[0].ID)
	}
}

func TestDedup(t *testing.T) {
	j := New(Options{Dedup: true})
	for i := 0; i < 5; i++ {
		j.Add(Entry{Level: "WARN", Message: "rules disappeared"})
	}
	j.Add(Entry{Level: "INFO", Message: "other"})
	p := j.Find(Query{}, nil)
	if assert.Len(t, p.Entries, 2, "duplicates were not collapsed") {
		assert.Equal(t, 5, p.Entries[1].Count, "duplicates were not collapsed")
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
	assert.Equal(t, uint64(61), e.ID)
	assert.GreaterOrEqual(t, len(j2.Find(Query{Limit: 1000}, nil).Entries), 10)
	var buf bytes.Buffer
	require.NoError(t, j2.Export(&buf, Routes, time.Now().Add(-time.Hour), nil))
	assert.Contains(t, buf.String(), "after.restart")
	assert.Contains(t, buf.String(), "group «Video»")
}

func TestPersistenceRetriesAfterStorageRecovers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "journal")
	require.NoError(t, os.WriteFile(dir, nil, 0o600))
	path := filepath.Join(dir, "audit.jsonl")
	synctest.Test(t, func(t *testing.T) {
		j := New(Options{File: path})
		defer j.Close()
		j.Add(Entry{Message: "storage unavailable"})
		require.NoError(t, os.Remove(dir))
		time.Sleep(time.Minute - time.Nanosecond)
		skipped := j.Add(Entry{Message: "still in backoff"})
		_, err := os.Stat(path)
		require.ErrorIs(t, err, os.ErrNotExist, "journal wrote before retry deadline")
		time.Sleep(time.Nanosecond)
		saved := j.Add(Entry{Message: "storage recovered"})
		entries := j.Find(Query{}, nil).Entries
		require.Len(t, entries, 3, "memory lost entries during backoff")
		require.Equal(t, skipped.ID, entries[1].ID, "memory lost entries during backoff")
		entries = New(Options{File: path}).Find(Query{}, nil).Entries
		require.Len(t, entries, 1, "persisted entries after recovery")
		require.Equal(t, saved.ID, entries[0].ID, "persisted entries after recovery")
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
			require.NoError(t, os.WriteFile(held, []byte(backupData), 0o600))
			if tc.active != "" {
				require.NoError(t, os.WriteFile(opt.File, []byte(tc.active), 0o600))
			}
			require.NoError(t, os.Symlink(backup, backup))
			j := New(opt)
			defer j.Close()
			first := j.Add(Entry{Message: "first new entry"})
			second := j.Add(Entry{Message: "second new entry"})
			require.ErrorIs(t, j.Visit(func(Entry) error { return nil }), syscall.ELOOP, "export did not report the unreadable backup")
			require.Equal(t, tc.next, first.ID)
			require.Equal(t, first.ID+1, second.ID)
			j.Close()
			target, err := os.Readlink(backup)
			require.NoError(t, err, "unreadable backup changed without rotation")
			require.Equal(t, backup, target, "unreadable backup changed without rotation")
			require.NoError(t, os.Rename(held, backup))
			raw, err := os.ReadFile(backup)
			require.NoError(t, err, "backup changed without rotation")
			require.Equal(t, backupData, string(raw), "backup changed without rotation")
			restored := New(opt)
			defer restored.Close()
			page := restored.Find(Query{Limit: 1}, nil).Entries
			require.Len(t, page, 1, "last append was not restored")
			require.Equal(t, second.ID, page[0].ID)
			require.Equal(t, second.Message, page[0].Message)
			page = restored.Find(Query{Before: second.ID, Limit: 1}, nil).Entries
			require.Len(t, page, 1, "previous append was not paged in order")
			require.Equal(t, first.ID, page[0].ID)
			require.Equal(t, first.Message, page[0].Message)
			want := []string{"old entry", "last backup"}
			if tc.active != "" {
				want = append(want, "last active")
			}
			want = append(want, first.Message, second.Message)
			for _, instance := range []*Journal{j, restored} {
				var history []string
				require.NoError(t, instance.Visit(func(e Entry) error {
					history = append(history, e.Message)
					return nil
				}))
				require.Equal(t, want, history, "merged history")
			}
			fresh := restored.Add(Entry{Message: "after backup access returns"})
			require.Equal(t, max(uint64(20), second.ID)+1, fresh.ID, "ID after restoring backup")
		})
	}
}

func TestPersistenceWaitsForUnreadableActiveFile(t *testing.T) {
	opt := Options{File: filepath.Join(t.TempDir(), "routes.jsonl")}
	const old = `{"id":25,"message":"last active"}` + "\n"
	held := opt.File + ".held"
	require.NoError(t, os.WriteFile(held, []byte(old), 0o600))
	require.NoError(t, os.Symlink(opt.File, opt.File))
	synctest.Test(t, func(t *testing.T) {
		j := New(opt)
		defer j.Close()
		live := j.Add(Entry{Message: "in memory during outage"})
		target, err := os.Readlink(opt.File)
		require.NoError(t, err, "unreadable active file changed before recovery")
		require.Equal(t, opt.File, target, "unreadable active file changed before recovery")
		require.NoError(t, os.Rename(held, opt.File))
		raw, err := os.ReadFile(opt.File)
		require.NoError(t, err, "journal wrote before checking active history")
		require.Equal(t, old, string(raw), "journal wrote before checking active history")
		time.Sleep(time.Minute)
		fresh := j.Add(Entry{Message: "active recovered"})
		require.Equal(t, uint64(26), fresh.ID)
		require.Less(t, live.ID, uint64(25))
		entries := New(opt).Find(Query{}, nil).Entries
		require.Len(t, entries, 2, "active history is out of order after recovery")
		require.Equal(t, fresh.ID, entries[0].ID)
		require.Equal(t, uint64(25), entries[1].ID)
	})
}

func TestPersistenceKeepsOverlappingHistoryAfterFailedRescan(t *testing.T) {
	opt := Options{File: filepath.Join(t.TempDir(), "system.jsonl")}
	synctest.Test(t, func(t *testing.T) {
		j := New(opt)
		defer j.Close()
		active := j.Add(Entry{Message: "active entry"})
		j.mu.Lock()
		closeErr := j.closeFileLocked()
		j.mu.Unlock()
		require.NoError(t, closeErr)
		require.NoError(t, os.WriteFile(opt.File+".1", []byte("{\"id\":1,\"message\":\"backup entry\"}\n"), 0o600))
		held := opt.File + ".held"
		require.NoError(t, os.Rename(opt.File, held))
		require.NoError(t, os.Mkdir(opt.File, 0o700))
		j.Add(Entry{Message: "cannot open active file"})
		time.Sleep(time.Minute)
		j.Add(Entry{Message: "cannot rescan active file"})
		j.mu.Lock()
		retrying, rescan := !j.retryAt.IsZero(), j.rescan
		j.mu.Unlock()
		require.True(t, retrying, "expected persistence outage before recovery")
		require.True(t, rescan, "expected rescan flag set after failed reopen")
		require.NoError(t, os.Remove(opt.File))
		require.NoError(t, os.Rename(held, opt.File))
		var overlap []string
		require.NoError(t, j.Visit(func(e Entry) error {
			if e.ID == active.ID {
				overlap = append(overlap, e.Message)
			}
			return nil
		}))
		require.Equal(t, []string{"backup entry", "active entry"}, overlap, "export lost or duplicated overlapping records")
	})
}

func TestPersistenceKeepsOverlappingHistoryWhenActiveFileReturns(t *testing.T) {
	opt := Options{File: filepath.Join(t.TempDir(), "system.jsonl")}
	require.NoError(t, os.Mkdir(opt.File, 0o700))
	require.NoError(t, os.WriteFile(opt.File+".1", []byte("{\"id\":1,\"message\":\"backup entry\"}\n"), 0o600))
	synctest.Test(t, func(t *testing.T) {
		j := New(opt)
		defer j.Close()
		j.Add(Entry{Message: "cannot read active file"})
		require.NoError(t, os.Remove(opt.File))
		require.NoError(t, os.WriteFile(opt.File, []byte("{\"id\":1,\"message\":\"active entry\"}\n"), 0o600))
		time.Sleep(time.Minute)
		j.Add(Entry{Message: "new after recovery"})
		var overlap []string
		require.NoError(t, j.Visit(func(e Entry) error {
			if e.ID == 1 {
				overlap = append(overlap, e.Message)
			}
			return nil
		}))
		require.Equal(t, []string{"backup entry", "active entry"}, overlap, "export lost or duplicated overlapping records")
	})
}

func TestPersistenceRetriesAfterAnAppendFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		opt := Options{File: filepath.Join(t.TempDir(), "system.jsonl"), Dedup: true}
		j := New(opt)
		defer j.Close()
		old := j.Add(Entry{Message: "saved before failure"})
		require.NoError(t, j.file.Close())
		f, err := os.Open(opt.File)
		require.NoError(t, err)
		// Fail the next append without changing the saved history.
		j.file = f
		live := j.Add(Entry{Message: "append failed"})
		time.Sleep(time.Minute)
		repeat := j.Add(Entry{Message: live.Message})
		require.Equal(t, live.ID, repeat.ID, "failed append changed the live repeat")
		require.Equal(t, 2, repeat.Count, "failed append changed the live repeat")
		entries := New(opt).Find(Query{}, nil).Entries
		require.Len(t, entries, 2, "saved history after append recovery")
		require.Equal(t, live.ID, entries[0].ID)
		require.Equal(t, 2, entries[0].Count)
		require.Equal(t, old.ID, entries[1].ID)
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
			require.NoError(t, os.Mkdir(hidden, 0o700))
			const name = "system.jsonl"
			backup := `{"id":1,"message":"old entry"}` + "\n" + `{"id":20,"message":"last backup"}` + "\n"
			require.NoError(t, os.WriteFile(filepath.Join(hidden, name+".1"), []byte(backup), 0o600))
			if tc.active != "" {
				require.NoError(t, os.WriteFile(filepath.Join(hidden, name), []byte(tc.active), 0o600))
			}
			unavailable := filepath.Join(dir, "journal")
			if !tc.failOnOpen {
				require.NoError(t, os.WriteFile(unavailable, nil, 0o600))
			}
			synctest.Test(t, func(t *testing.T) {
				opt := Options{File: filepath.Join(unavailable, name), Dedup: true}
				j := New(opt)
				defer j.Close()
				if tc.failOnOpen {
					require.NoError(t, os.WriteFile(unavailable, nil, 0o600))
				}
				ch, cancel := j.Subscribe()
				defer cancel()
				live := j.Add(Entry{Message: "live during outage"})
				require.NoError(t, os.Remove(unavailable))
				require.NoError(t, os.Rename(hidden, unavailable))
				time.Sleep(time.Minute)
				repeat := j.Add(Entry{Message: live.Message})
				fresh := j.Add(Entry{Message: "new after recovery"})
				first, update := <-ch, <-ch
				require.Equal(t, live.ID, first.ID, "recovery changed a published ID")
				require.Equal(t, live.ID, update.ID, "recovery changed a published ID")
				require.Equal(t, 2, update.Count)
				require.Equal(t, live.ID, repeat.ID)
				require.Equal(t, tc.last+1, fresh.ID, "recovery reused a disk ID")
				var history []string
				require.NoError(t, j.Visit(func(e Entry) error {
					history = append(history, e.Message)
					return nil
				}))
				want := []string{"old entry", live.Message, "last backup"}
				if tc.active != "" {
					want = append(want, "last active")
				}
				want = append(want, fresh.Message)
				require.Equal(t, want, history, "merged history")
				entries := New(opt).Find(Query{}, nil).Entries
				require.Len(t, entries, len(want)-1, "restored history is out of order or a conflicting repeat reached disk")
				require.Equal(t, fresh.ID, entries[0].ID)
				require.Equal(t, tc.last, entries[1].ID)
				require.Equal(t, "old entry", entries[len(entries)-1].Message)
			})
		})
	}
}

func TestPersistenceRescansAfterOversizedRetry(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "journal")
	require.NoError(t, os.WriteFile(dir, nil, 0o600))
	synctest.Test(t, func(t *testing.T) {
		opt := Options{File: filepath.Join(dir, "system.jsonl"), MaxBytes: 512}
		j := New(opt)
		defer j.Close()
		j.Add(Entry{Message: "live during outage"})
		require.NoError(t, os.Remove(dir))
		require.NoError(t, os.Mkdir(dir, 0o700))
		time.Sleep(time.Minute)
		j.Add(Entry{Message: strings.Repeat("x", 512)})
		require.NoError(t, os.WriteFile(opt.File, []byte("{\"id\":25,\"message\":\"old entry\"}\n"), 0o600))
		fresh := j.Add(Entry{Message: "new after recovery"})
		entries := New(opt).Find(Query{}, nil).Entries
		require.Equal(t, uint64(26), fresh.ID)
		require.Len(t, entries, 2, "recovered history is out of order")
		require.Equal(t, uint64(26), entries[0].ID)
		require.Equal(t, uint64(25), entries[1].ID)
	})
}

func TestFailedRotationKeepsFileBoundedAndMemoryLive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "system.jsonl")
	require.NoError(t, os.Mkdir(path+".1", 0o700))
	diag, err := os.Create(filepath.Join(dir, "stderr"))
	require.NoError(t, err)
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
			require.Equal(t, skipped.ID, e.ID)
		default:
			require.Fail(t, "rotation failure prevented delivery to subscriber")
		}
		time.Sleep(time.Minute)
		for range 10 {
			j.Add(skipped)
		}
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		require.LessOrEqual(t, int64(len(raw)), opt.MaxBytes, "failed rotation appended to the active file")
		require.NotContains(t, string(raw), skipped.Message, "failed rotation appended to the active file")
		require.NoError(t, os.Remove(path+".1"))
		time.Sleep(time.Minute)
		last := j.Add(Entry{Message: strings.Repeat("c", 100)})
		entries := New(opt).Find(Query{}, nil).Entries
		require.Len(t, entries, 2, "persisted entries after rotation recovered")
		require.Equal(t, last.ID, entries[0].ID)
		require.Equal(t, first.ID, entries[1].ID)
		log, err := os.ReadFile(diag.Name())
		require.NoError(t, err)
		require.Equal(t, 1, bytes.Count(log, []byte("journal persistence paused")), "warnings during one storage outage: %s", log)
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
		require.NoError(t, os.Mkdir(routePath, 0o700))
		routes.Add(Entry{Host: "example.com"})
		routes.Flush()
		// If the route warning went through persistence, system.jsonl now
		// exists as a file and cannot be blocked by this directory.
		require.NoError(t, os.Mkdir(systemPath, 0o700))
		sys.Add(Entry{Message: "system write fails too"})
		sys.Flush()
		time.Sleep(time.Minute)
		routes.Add(Entry{Host: "example.net"})
		routes.Flush()
		pending := sys.Add(Entry{Message: "system retry still fails"})
		sys.Flush()
		warnings := sys.Find(Query{Text: "journal persistence paused"}, nil).Entries
		require.Len(t, warnings, 2, "expected one warning for each failed journal")
		require.Contains(t, warnings[0].Message, systemPath)
		require.Contains(t, warnings[1].Message, routePath)
		require.NoError(t, os.Remove(systemPath))
		time.Sleep(time.Minute)
		ch, cancel := sys.Subscribe()
		defer cancel()
		// A busy System journal can repeat the last message throughout an outage.
		saved := sys.Add(Entry{Message: pending.Message})
		sys.Flush()
		update := <-ch
		require.Equal(t, pending.ID, saved.ID, "retry replaced the repeated System entry")
		require.Equal(t, 2, saved.Count)
		require.Equal(t, saved.ID, update.ID)
		require.Equal(t, 2, update.Count)
		entries := New(Options{File: systemPath}).Find(Query{}, nil).Entries
		require.Len(t, entries, 1, "system warnings persisted or blocked recovery")
		require.Equal(t, saved.ID, entries[0].ID)
		require.Equal(t, 2, entries[0].Count)
		require.NoError(t, os.Remove(systemPath))
		require.NoError(t, os.Mkdir(systemPath, 0o700))
		sys.Add(Entry{Message: "new storage outage"})
		sys.Flush()
		warnings = sys.Find(Query{Text: "journal persistence paused"}, nil).Entries
		require.Len(t, warnings, 3, "new outage was not reported after recovery")
		require.Contains(t, warnings[0].Message, systemPath)
	})
}

func TestPersistenceSkipsOversizedEntriesAndRecoversFromPartialLine(t *testing.T) {
	opt := Options{File: filepath.Join(t.TempDir(), "audit.jsonl"), MaxBytes: 200}
	require.NoError(t, os.WriteFile(opt.File, []byte(`{"id":`), 0o600))
	j := New(opt)
	defer j.Close()
	large := j.Add(Entry{Message: strings.Repeat("x", 300)})
	normal := j.Add(Entry{Message: "fits"})
	entries := j.Find(Query{}, nil).Entries
	require.Len(t, entries, 2, "oversized entry not retained in memory")
	require.Equal(t, large.ID, entries[1].ID)
	entries = New(opt).Find(Query{}, nil).Entries
	require.Len(t, entries, 1, "persisted entries after partial line and oversized entry")
	require.Equal(t, normal.ID, entries[0].ID)
}

func TestPersistenceKeepsOversizedRepeatsDeduplicatedAfterBackoff(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "journal")
	require.NoError(t, os.WriteFile(dir, nil, 0o600))
	synctest.Test(t, func(t *testing.T) {
		opt := Options{File: filepath.Join(dir, "system.jsonl"), Memory: 4, MaxBytes: 200, Dedup: true}
		j := New(opt)
		defer j.Close()
		old := j.Add(Entry{Message: "older message"})
		large := j.Add(Entry{Message: strings.Repeat("x", 300)})
		require.NoError(t, os.Remove(dir))
		time.Sleep(time.Minute)
		for range 20 {
			j.Add(Entry{Message: large.Message})
		}
		entries := j.Find(Query{}, nil).Entries
		require.Len(t, entries, 2, "oversized repeats displaced history or changed ID")
		require.Equal(t, large.ID, entries[0].ID)
		require.Equal(t, 21, entries[0].Count)
		require.Equal(t, old.ID, entries[1].ID)
		saved := j.Add(Entry{Message: "fits"})
		entries = New(opt).Find(Query{}, nil).Entries
		require.Len(t, entries, 1, "persisted entries after oversized repeats")
		require.Equal(t, saved.ID, entries[0].ID)
	})
}

func TestSubscribe(t *testing.T) {
	j := New(Options{})
	ch, cancel := j.Subscribe()
	defer cancel()
	j.Add(Entry{Message: "hello"})
	select {
	case e := <-ch:
		assert.Equal(t, "hello", e.Message)
	case <-time.After(time.Second):
		require.Fail(t, "entry was not received")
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
	require.NoError(t, err)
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
		assert.Equal(t, want, DescribeRule(cfg, raw), "rule %q", raw)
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
		assert.Equal(t, want, DescribeRuleWithClientClasses(cfg, raw, classes), "rule %q", raw)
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
			require.Equal(t, tc.want, DescribeRule(cfg, tc.rule), "rule %q", tc.rule)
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
			require.Equal(t, tc.want, DescribeRuleWithClientClasses(tc.cfg, tc.rule, nil), "rule %q", tc.rule)
		})
	}
}

func TestMasker(t *testing.T) {
	cfg, err := model.Parse([]byte(strings.Replace(rulesYAML, "name: All except Russia", `name: "All except Russia"`, 1)))
	require.NoError(t, err)
	mask := Masker(cfg, "panel-token-123")
	got := mask("dial socks5://user:s3cr3tpass@203.0.113.9:1080 failed; pass s3cr3tpass; token panel-token-123")
	assert.NotContains(t, got, "s3cr3tpass", "secret remains")
	assert.NotContains(t, got, "panel-token-123", "secret remains")
}

func TestTextExportPreservesRecordBoundaries(t *testing.T) {
	const secret = "demo\r\nsecret"
	j := New(Options{})
	j.Add(Entry{Message: "value=" + secret + "\r\nnext\u2028field\u001b"})
	j.Add(Entry{Message: "second event"})

	var out bytes.Buffer
	require.NoError(t, j.Export(&out, System, time.Time{}, func(line string) string {
		return strings.ReplaceAll(line, secret, "[redacted]")
	}))
	got := out.String()
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	require.Len(t, lines, 2, "unexpected text export: %q", got)
	require.Contains(t, lines[0], "value=[redacted]")
	require.Contains(t, lines[1], "second event")
	require.False(t, strings.ContainsAny(got, "\r\u2028\u001b"), "unexpected control chars in export: %q", got)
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
			require.Len(t, p.Entries, 1)
			require.Equal(t, uint64(2), p.Entries[0].ID)
			require.Equal(t, 2, p.Entries[0].Count)
			require.Equal(t, "before\uFFFDafter id=x", p.Entries[0].Message)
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
			require.Len(t, p.Entries, 1)
			require.Equal(t, uint64(1), p.Entries[0].ID)
			require.Equal(t, details, p.Entries[0].Details)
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
	require.NoError(t, j.Export(&out, System, time.Time{}, Masker(cfg)))
	got := out.String()
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	require.Len(t, lines, 2, "unexpected text export: %q", got)
	require.Contains(t, lines[0], "server rejected "+masked)
	require.True(t, strings.HasSuffix(lines[1], "second event"), "line[1]=%q", lines[1])
	require.NotContains(t, got, "synthetic")
}

func TestReadSingBox(t *testing.T) {
	j := New(Options{Dedup: true})
	in := "+0300 2026-11-05 23:24:50 WARN [3881452 5.1s] outbound/fi: dial tcp: i/o timeout\n" +
		"+0300 2026-11-05 23:24:51 DEBUG skipped\n" +
		"ERROR router: rule-set geoip-ru: not found\n"
	var mirror bytes.Buffer
	ReadSingBox(strings.NewReader(in), j, &mirror)
	p := j.Find(Query{}, nil)
	if assert.Len(t, p.Entries, 2) {
		assert.Equal(t, "WARN", p.Entries[1].Level)
		assert.Equal(t, "outbound/fi: dial tcp: i/o timeout", p.Entries[1].Message)
		assert.Equal(t, "sing-box", p.Entries[0].Source)
	}
	assert.Contains(t, mirror.String(), "DEBUG", "stderr lines must remain unchanged")
}

func TestReadSingBoxQUICCancelFilter(t *testing.T) {
	j := New(Options{})
	const line = "+0300 2026-11-05 23:24:50 ERROR [1234 5ms] connection: connection upload closed: stream 276 canceled by remote with error code 0\n"
	var mirror bytes.Buffer
	ReadSingBox(strings.NewReader(line), j, &mirror)
	got := j.Find(Query{}, nil).Entries
	require.Len(t, got, 1, "unfiltered parsed log")
	require.Equal(t, "ERROR", got[0].Level)
	require.Empty(t, j.Find(Query{HideQUICCancel: true}, nil).Entries, "filtered parsed log")
	require.Equal(t, line, mirror.String(), "stderr mirror")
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
		assert.Equal(t, tc.found, len(j.Find(Query{Text: tc.query}, nil).Entries) != 0, "message %q, query %q", tc.message, tc.query)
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
	if assert.Len(t, p.Entries, 2) {
		assert.Equal(t, "upstream is unavailable component=dns addr=1.1.1.1:53", p.Entries[1].Message)
		assert.Equal(t, "ERROR", p.Entries[0].Level)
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
			require.Len(t, p.Entries, 1)
			require.Equal(t, want, p.Entries[0].Message)
		})
	}
}

func TestClientFilterPreservesIPv6Identity(t *testing.T) {
	for _, value := range []string{"[2001:db8::1]:5000", "2001:db8::1", "[2001:db8::1]"} {
		e := Entry{Client: value}
		require.Equal(t, "2001:db8::1", e.field("client"), "client %s", value)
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
		require.NotContains(t, got, secret, "journal mask left secret")
	}
}

func TestMaskerRedactsHeaderProtectionKeyHex(t *testing.T) {
	const encoded = "pBNbQ3vIFMTZCbCkQtLObNUtsM9hAi+ZhlrgZbH0Xgc="
	raw, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)
	require.Len(t, raw, 32)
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
					require.Equal(t, want, got)
				})
			}
		})
	}
}
