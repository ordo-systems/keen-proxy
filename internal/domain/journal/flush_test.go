package journal

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readJSONLEntries(t *testing.T, path string) []Entry {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	out := make([]Entry, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			continue
		}
		var e Entry
		require.NoError(t, json.Unmarshal([]byte(line), &e), "invalid JSONL line: %s", line)
		out = append(out, e)
	}
	return out
}

func TestBufferedFlushTimerAndIdle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.jsonl")
	synctest.Test(t, func(t *testing.T) {
		j := New(Options{File: path, FlushInterval: 5 * time.Minute})
		defer j.Close()

		// No timer is armed when nothing is pending.
		j.mu.Lock()
		assert.Nil(t, j.flushTimer, "idle journal armed a flush timer")
		j.mu.Unlock()

		first := j.Add(Entry{Host: "one.example"})
		second := j.Add(Entry{Host: "two.example"})

		_, err := os.Stat(path)
		require.ErrorIs(t, err, os.ErrNotExist, "buffered entries written before flush interval")

		time.Sleep(5*time.Minute - time.Second)
		_, err = os.Stat(path)
		require.ErrorIs(t, err, os.ErrNotExist, "flush fired before interval elapsed")

		time.Sleep(time.Second)
		synctest.Wait()

		got := readJSONLEntries(t, path)
		require.Len(t, got, 2)
		assert.Equal(t, first.ID, got[0].ID)
		assert.Equal(t, second.ID, got[1].ID)

		// After a clean buffered flush, timer is disarmed and file fd is closed.
		j.mu.Lock()
		assert.Nil(t, j.flushTimer, "timer remained armed after flush")
		assert.Nil(t, j.file, "writable file descriptor remained open after buffered flush")
		assert.Empty(t, j.pending)
		assert.Zero(t, j.pendingBytes)
		j.mu.Unlock()
	})
}

func TestBufferedFlushByteThreshold(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.jsonl")
	synctest.Test(t, func(t *testing.T) {
		sample := Entry{Host: "a.example", Message: strings.Repeat("x", 100)}
		threshold := int(entryBytes(&sample)*2) - 10
		j := New(Options{File: path, FlushInterval: time.Hour, FlushBytes: threshold})
		defer j.Close()

		j.Add(sample)
		_, err := os.Stat(path)
		require.ErrorIs(t, err, os.ErrNotExist, "single entry below threshold flushed early")

		j.Add(sample)
		got := readJSONLEntries(t, path)
		require.Len(t, got, 2, "reaching FlushBytes must flush immediately")

		j.mu.Lock()
		assert.Nil(t, j.flushTimer, "early byte-threshold flush left timer armed")
		assert.Nil(t, j.file, "file remained open after byte-threshold flush")
		j.mu.Unlock()
	})
}

func TestBufferedFlushOnErrorWithCooldown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "system.jsonl")
	synctest.Test(t, func(t *testing.T) {
		j := New(Options{
			File:          path,
			FlushInterval: 30 * time.Minute,
			FlushBytes:    64 << 10,
			FlushOnError:  true,
		})
		defer j.Close()

		// INFO stays buffered.
		j.Add(Entry{Level: "INFO", Message: "boot"})
		_, err := os.Stat(path)
		require.ErrorIs(t, err, os.ErrNotExist)

		// First ERROR flushes immediately along with prior buffered INFO.
		j.Add(Entry{Level: "ERROR", Message: "first error"})
		got := readJSONLEntries(t, path)
		require.Len(t, got, 2)
		assert.Equal(t, "boot", got[0].Message)
		assert.Equal(t, "first error", got[1].Message)

		// Second ERROR within 30s cooldown stays buffered until cooldown ends.
		time.Sleep(errorFlushCooldown - time.Second)
		j.Add(Entry{Level: "ERROR", Message: "storm error"})
		got = readJSONLEntries(t, path)
		require.Len(t, got, 2, "error within cooldown bypassed rate limit")

		// Once cooldown expires, the buffered ERROR flushes automatically without
		// waiting for the 30-minute FlushInterval or another event.
		time.Sleep(time.Second)
		synctest.Wait()
		got = readJSONLEntries(t, path)
		require.Len(t, got, 3, "buffered error must flush when cooldown expires")
		assert.Equal(t, "storm error", got[2].Message)

		// Another ERROR immediately after the cooldown flush is rate-limited again,
		// while an ERROR after a full cooldown flushes immediately.
		time.Sleep(errorFlushCooldown)
		j.Add(Entry{Level: "ERROR", Message: "after cooldown"})
		got = readJSONLEntries(t, path)
		require.Len(t, got, 4)
		assert.Equal(t, "after cooldown", got[3].Message)
	})
}

func TestBufferedErrorShortensPendingRegularTimer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "system.jsonl")
	synctest.Test(t, func(t *testing.T) {
		j := New(Options{
			File:          path,
			FlushInterval: 30 * time.Minute,
			FlushBytes:    64 << 10,
			FlushOnError:  true,
		})
		defer j.Close()

		// First ERROR flushes immediately and starts the 30s cooldown.
		j.Add(Entry{Level: "ERROR", Message: "first error"})
		require.Len(t, readJSONLEntries(t, path), 1)

		// An INFO entry arms the regular 30-minute timer.
		time.Sleep(5 * time.Second)
		j.Add(Entry{Level: "INFO", Message: "between errors"})
		require.Len(t, readJSONLEntries(t, path), 1)

		// A second ERROR during cooldown must shorten the 30-minute timer to the
		// remaining cooldown window (25s).
		j.Add(Entry{Level: "ERROR", Message: "second error"})
		require.Len(t, readJSONLEntries(t, path), 1)

		time.Sleep(errorFlushCooldown - 6*time.Second)
		synctest.Wait()
		require.Len(t, readJSONLEntries(t, path), 1, "flushed before cooldown expired")

		time.Sleep(time.Second)
		synctest.Wait()
		got := readJSONLEntries(t, path)
		require.Len(t, got, 3, "expected INFO and second ERROR to flush when cooldown ended")
		assert.Equal(t, "between errors", got[1].Message)
		assert.Equal(t, "second error", got[2].Message)
	})
}

func TestBufferedDedupUpdatesPendingBeforeFlush(t *testing.T) {
	path := filepath.Join(t.TempDir(), "system.jsonl")
	synctest.Test(t, func(t *testing.T) {
		j := New(Options{
			File:          path,
			Dedup:         true,
			FlushInterval: 10 * time.Minute,
			FlushBytes:    64 << 10,
		})
		defer j.Close()

		t1 := time.Now()
		first := j.Add(Entry{Level: "WARN", Source: "keenproxy", Message: "repeated warning", Time: t1})
		t2 := t1.Add(5 * time.Second)
		second := j.Add(Entry{Level: "WARN", Source: "keenproxy", Message: "repeated warning", Time: t2})
		require.Equal(t, first.ID, second.ID)
		require.Equal(t, 2, second.Count)

		j.Flush()
		got := readJSONLEntries(t, path)
		require.Len(t, got, 1, "deduped pending entry wrote duplicate lines")
		assert.Equal(t, first.ID, got[0].ID)
		assert.Equal(t, 2, got[0].Count)
		assert.True(t, got[0].Time.Equal(t2), "expected updated timestamp on disk")
	})
}

func TestBufferedRotationMidBatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.jsonl")
	j := New(Options{
		File:          path,
		MaxBytes:      300,
		FlushInterval: 10 * time.Minute,
		FlushBytes:    64 << 10,
	})
	defer j.Close()

	var added []Entry
	for _, msg := range []string{
		strings.Repeat("a", 50),
		strings.Repeat("b", 50),
		strings.Repeat("c", 50),
	} {
		added = append(added, j.Add(Entry{Host: "example.org", Message: msg}))
	}

	// Before flush, Visit sees all 3 pending entries without duplication.
	var before []uint64
	require.NoError(t, j.Visit(func(e Entry) error {
		before = append(before, e.ID)
		return nil
	}))
	require.Equal(t, []uint64{added[0].ID, added[1].ID, added[2].ID}, before)

	j.Flush()

	backup := readJSONLEntries(t, path+".1")
	active := readJSONLEntries(t, path)
	require.NotEmpty(t, backup, "expected rotation into backup during batch flush")
	require.NotEmpty(t, active, "expected remaining entries in active file")
	require.Equal(t, len(added), len(backup)+len(active))

	// After flush with mid-batch rotation, Visit still sees all 3 entries exactly once in order.
	var after []uint64
	require.NoError(t, j.Visit(func(e Entry) error {
		after = append(after, e.ID)
		return nil
	}))
	require.Equal(t, []uint64{added[0].ID, added[1].ID, added[2].ID}, after)
}

func TestBufferedOutageDropsPendingAndRecoversWithoutBacklog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.jsonl")
	synctest.Test(t, func(t *testing.T) {
		j := New(Options{
			File:          path,
			FlushInterval: time.Minute,
			FlushBytes:    64 << 10,
		})
		defer j.Close()

		require.NoError(t, os.Mkdir(path, 0o700))
		j.Add(Entry{Host: "dropped-1.example"})
		require.Error(t, j.Flush())

		// While in backoff, new entries must not accumulate in j.pending.
		j.Add(Entry{Host: "dropped-2.example"})
		j.mu.Lock()
		assert.Empty(t, j.pending, "pending buffer grew during persistence outage backoff")
		assert.Zero(t, j.pendingBytes)
		j.mu.Unlock()

		// Resolve outage and wait for backoff to expire.
		require.NoError(t, os.Remove(path))
		time.Sleep(persistenceBackoff)

		recovered := j.Add(Entry{Host: "recovered.example"})
		require.NoError(t, j.Flush())

		got := readJSONLEntries(t, path)
		require.Len(t, got, 1, "outage backlog was replayed on recovery")
		assert.Equal(t, recovered.ID, got[0].ID)
		assert.Equal(t, "recovered.example", got[0].Host)
	})
}

func TestBufferedVisitAndExportBeforeAndAfterFlush(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	j := New(Options{
		File:          path,
		FlushInterval: 10 * time.Minute,
		FlushBytes:    64 << 10,
	})
	defer j.Close()

	j.Add(Entry{Actor: "user", Action: "first", Target: "config", Result: "ok"})
	j.Flush()
	j.Add(Entry{Actor: "user", Action: "second", Target: "config", Result: "ok"})

	var before strings.Builder
	require.NoError(t, j.Export(&before, Audit, time.Time{}, nil))
	assert.Equal(t, 2, strings.Count(before.String(), "\n"), "export before flush: %s", before.String())
	assert.Contains(t, before.String(), "first")
	assert.Contains(t, before.String(), "second")

	j.Flush()

	var after strings.Builder
	require.NoError(t, j.Export(&after, Audit, time.Time{}, nil))
	assert.Equal(t, 2, strings.Count(after.String(), "\n"), "export after flush: %s", after.String())
	assert.Equal(t, before.String(), after.String())
}

func TestBufferedCloseFlushesPendingEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.jsonl")
	synctest.Test(t, func(t *testing.T) {
		j := New(Options{
			File:          path,
			FlushInterval: 30 * time.Minute,
			FlushBytes:    256 << 10,
		})

		first := j.Add(Entry{Host: "close-1.example"})
		second := j.Add(Entry{Host: "close-2.example"})
		_, err := os.Stat(path)
		require.ErrorIs(t, err, os.ErrNotExist)

		j.Close()

		got := readJSONLEntries(t, path)
		require.Len(t, got, 2)
		assert.Equal(t, first.ID, got[0].ID)
		assert.Equal(t, second.ID, got[1].ID)
	})
}

func TestBufferedSnapshotIncludesEvictedPendingEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.jsonl")
	j := New(Options{
		Memory:        2,
		File:          path,
		FlushInterval: 10 * time.Minute,
		FlushBytes:    64 << 10,
	})
	defer j.Close()

	wantIDs := make([]uint64, 0, 5)
	hosts := []string{"one.example", "two.example", "three.example", "four.example", "five.example"}
	for _, host := range hosts {
		wantIDs = append(wantIDs, j.Add(Entry{Host: host}).ID)
	}

	// Confirm earlier entries were evicted from the bounded ring while still pending.
	j.mu.Lock()
	ringLen, pendingLen := len(j.ring), len(j.pending)
	j.mu.Unlock()
	require.Less(t, ringLen, 5, "expected ring eviction before flush")
	require.Equal(t, 5, pendingLen, "expected all 5 entries still buffered in pending")

	var beforeIDs []uint64
	require.NoError(t, j.Visit(func(e Entry) error {
		beforeIDs = append(beforeIDs, e.ID)
		return nil
	}))
	assert.Equal(t, wantIDs, beforeIDs, "Visit before flush must include evicted pending entries without duplicates")

	var beforeExport strings.Builder
	require.NoError(t, j.Export(&beforeExport, Routes, time.Time{}, nil))
	assert.Equal(t, 5, strings.Count(beforeExport.String(), "\n"), "export before flush: %s", beforeExport.String())
	for _, host := range hosts {
		assert.Contains(t, beforeExport.String(), host)
	}

	require.NoError(t, j.Flush())

	var afterIDs []uint64
	require.NoError(t, j.Visit(func(e Entry) error {
		afterIDs = append(afterIDs, e.ID)
		return nil
	}))
	assert.Equal(t, wantIDs, afterIDs, "Visit after flush must return all 5 entries without duplicates")

	var afterExport strings.Builder
	require.NoError(t, j.Export(&afterExport, Routes, time.Time{}, nil))
	assert.Equal(t, 5, strings.Count(afterExport.String(), "\n"), "export after flush: %s", afterExport.String())
	assert.Equal(t, beforeExport.String(), afterExport.String())
}

func TestSetFlushReturnsJoinedErrors(t *testing.T) {
	dir := t.TempDir()
	routesPath := filepath.Join(dir, "routes.jsonl")
	auditPath := filepath.Join(dir, "audit.jsonl")

	set := Set{
		Routes: New(Options{File: routesPath, FlushInterval: 10 * time.Minute, FlushBytes: 64 << 10}),
		Audit:  New(Options{File: auditPath, FlushInterval: 10 * time.Minute, FlushBytes: 64 << 10}),
	}
	defer func() {
		for _, j := range set {
			j.Close()
		}
	}()

	set[Routes].Add(Entry{Host: "one.example"})
	set[Audit].Add(Entry{Actor: "user", Action: "test", Target: "config", Result: "ok"})

	require.NoError(t, os.Mkdir(routesPath, 0o700))
	require.NoError(t, os.Mkdir(auditPath, 0o700))

	err := set.Flush()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "routes.jsonl")
	assert.Contains(t, err.Error(), "audit.jsonl")
}

func TestBufferedRescanBeforeAssigningIDAfterStartupOutage(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "routes.jsonl")
	held := path + ".held"
	old := "{\"id\":25,\"host\":\"prior.example\"}\n"
	require.NoError(t, os.WriteFile(held, []byte(old), 0o600))
	require.NoError(t, os.Mkdir(path, 0o700))

	synctest.Test(t, func(t *testing.T) {
		j := New(Options{
			File:          path,
			FlushInterval: 10 * time.Minute,
			FlushBytes:    64 << 10,
		})
		defer j.Close()

		// While the active file is unreadable, adding an entry triggers rescan
		// failure, enters persistence backoff, and records the entry in memory only.
		outageEntry := j.Add(Entry{Host: "during-outage.example"})
		require.Less(t, outageEntry.ID, uint64(25))

		// Restore the active file containing history up to ID 25 and wait past backoff.
		require.NoError(t, os.Remove(path))
		require.NoError(t, os.Rename(held, path))
		time.Sleep(persistenceBackoff + time.Second)

		// First entry added after backoff must rescan before assigning its ID so it
		// receives ID 26 and is persisted on Flush().
		recovered := j.Add(Entry{Host: "recovered.example"})
		require.Equal(t, uint64(26), recovered.ID)
		require.NoError(t, j.Flush())

		got := readJSONLEntries(t, path)
		require.Len(t, got, 2)
		assert.Equal(t, uint64(25), got[0].ID)
		assert.Equal(t, "prior.example", got[0].Host)
		assert.Equal(t, uint64(26), got[1].ID)
		assert.Equal(t, "recovered.example", got[1].Host)
	})
}

func TestBufferedRepeatedFlushFailuresReturnErrorsWithSingleOutageWarning(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "routes.jsonl")

	synctest.Test(t, func(t *testing.T) {
		sys := New(Options{})
		defer sys.Close()

		j := New(Options{
			File:          path,
			FlushInterval: 10 * time.Minute,
			FlushBytes:    64 << 10,
		})
		j.system = sys
		defer j.Close()

		j.Add(Entry{Host: "first.example"})
		require.NoError(t, os.Mkdir(path, 0o700))
		err1 := j.Flush()
		require.Error(t, err1, "first failing Flush must return an error")

		time.Sleep(persistenceBackoff + time.Second)

		// Allow Add to enqueue the next entry, then fail again on Flush while
		// still in the same persistence outage (retryAt remains non-zero).
		require.NoError(t, os.Remove(path))
		j.Add(Entry{Host: "second.example"})
		require.NoError(t, os.Mkdir(path, 0o700))
		err2 := j.Flush()
		require.Error(t, err2, "repeated failing Flush after backoff must still return an error")

		warnings := sys.Find(Query{Text: "journal persistence paused"}, nil).Entries
		require.Len(t, warnings, 1, "repeated failures within the same outage must log only one warning")
	})
}

func TestBufferedRescansAfterOversizedRetry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "system.jsonl")

	synctest.Test(t, func(t *testing.T) {
		require.NoError(t, os.Mkdir(path, 0o700))

		j := New(Options{
			File:          path,
			MaxBytes:      200,
			FlushInterval: 10 * time.Minute,
			FlushBytes:    64 << 10,
		})
		defer j.Close()

		// Trigger outage while the active file is unavailable.
		j.Add(Entry{Level: "INFO", Message: "during outage"})
		time.Sleep(persistenceBackoff + time.Second)

		// Storage is accessible again, but prior history has not reappeared yet.
		require.NoError(t, os.Remove(path))
		j.Add(Entry{Level: "INFO", Message: strings.Repeat("x", 220)})
		require.NoError(t, j.Flush())

		// Prior history up to ID 25 returns before the next normal entry.
		require.NoError(t, os.WriteFile(path, []byte("{\"id\":25,\"message\":\"prior\"}\n"), 0o600))

		fresh := j.Add(Entry{Level: "INFO", Message: "after oversized"})
		require.Equal(t, uint64(26), fresh.ID, "buffered recovery must rescan again after a skipped oversized entry")
		require.NoError(t, j.Flush())

		got := readJSONLEntries(t, path)
		require.Len(t, got, 2)
		assert.Equal(t, uint64(25), got[0].ID)
		assert.Equal(t, uint64(26), got[1].ID)
		assert.Equal(t, "after oversized", got[1].Message)
	})
}

func TestBufferedRescanRunsOnceAcrossMultipleAdds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "routes.jsonl")

	synctest.Test(t, func(t *testing.T) {
		require.NoError(t, os.Mkdir(path, 0o700))

		j := New(Options{
			File:          path,
			FlushInterval: 30 * time.Minute,
			FlushBytes:    256 << 10,
		})
		defer j.Close()

		// Trigger outage while the active file is unavailable, then let backoff expire.
		j.Add(Entry{Host: "during-outage.example"})
		time.Sleep(persistenceBackoff + time.Second)

		// Storage returns with history up to ID 25.
		require.NoError(t, os.Remove(path))
		prior := []byte("{\"id\":25,\"host\":\"prior.example\"}\n")
		require.NoError(t, os.WriteFile(path, prior, 0o600))

		// First eligible Add scans disk once and reconciles IDs.
		first := j.Add(Entry{Host: "first.example"})
		require.Equal(t, uint64(26), first.ID)

		// Replace the active file with a directory. If subsequent buffered Adds
		// re-ran scanHistory, they would hit an open error, enter outage backoff,
		// and discard pending entries.
		require.NoError(t, os.Remove(path))
		require.NoError(t, os.Mkdir(path, 0o700))

		for i := 0; i < 5; i++ {
			e := j.Add(Entry{Host: fmt.Sprintf("route-%d.example", i)})
			require.Equal(t, uint64(27+i), e.ID)
		}

		// Restore the history file before Flush; all 6 buffered entries must persist.
		require.NoError(t, os.Remove(path))
		require.NoError(t, os.WriteFile(path, prior, 0o600))
		require.NoError(t, j.Flush())

		got := readJSONLEntries(t, path)
		require.Len(t, got, 7)
		assert.Equal(t, uint64(25), got[0].ID)
		assert.Equal(t, uint64(26), got[1].ID)
		assert.Equal(t, uint64(31), got[6].ID)
	})
}
