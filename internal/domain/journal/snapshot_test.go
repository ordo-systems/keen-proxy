package journal

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestVisitSnapshotsRepetitionsWithoutBlockingWriters(t *testing.T) {
	j := New(Options{File: filepath.Join(t.TempDir(), "system.jsonl"), Dedup: true})
	defer j.Close()
	now := time.Now()
	j.Add(Entry{Message: "repeat", Time: now})
	j.Add(Entry{Message: "repeat", Time: now.Add(time.Second)})
	j.Add(Entry{Message: "other", Time: now.Add(2 * time.Second)})
	var entries []Entry
	err := j.Visit(func(e Entry) error {
		entries = append(entries, e)
		if len(entries) == 1 {
			j.Add(Entry{Message: "new", Time: now.Add(3 * time.Second)})
		}
		return nil
	})
	require.NoError(t, err)
	require.Len(t, entries, 2)
	require.Equal(t, uint64(1), entries[0].ID)
	require.Equal(t, 2, entries[0].Count)
	require.Equal(t, uint64(2), entries[1].ID)
}

func TestVisitSkipsOverlongRowsAndPreservesFollowingHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	data := strings.Repeat("x", 2<<20) + "\n" + `{"id":12,"action":"kept"}` + "\n"
	require.NoError(t, os.WriteFile(path, []byte(data), 0o600))
	j := New(Options{File: path, MaxBytes: 4 << 20})
	defer j.Close()
	j.Add(Entry{Action: "new"})
	var ids []uint64
	require.NoError(t, j.Visit(func(e Entry) error {
		ids = append(ids, e.ID)
		return nil
	}))
	require.Equal(t, []uint64{12, 13}, ids)
}

func TestVisitMergesMemoryAndDiskRetention(t *testing.T) {
	for _, tc := range []struct {
		name     string
		memory   int
		maxBytes int64
	}{
		{"memory outlives rotation", 10, 100},
		{"disk outlives memory", 1, 1 << 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := New(Options{File: filepath.Join(t.TempDir(), "routes.jsonl"), Memory: tc.memory, MaxBytes: tc.maxBytes})
			defer j.Close()
			for range 4 {
				j.Add(Entry{Host: "example.test"})
			}
			var ids []uint64
			require.NoError(t, j.Visit(func(e Entry) error {
				ids = append(ids, e.ID)
				return nil
			}))
			require.Equal(t, []uint64{1, 2, 3, 4}, ids)
		})
	}
}
