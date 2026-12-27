package journal

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
)

type diskSnapshot struct {
	*os.File
	size    int64
	storage entryStorage
}

// snapshot opens the retained files before rotation can replace them and
// records their lengths so concurrent appends do not enter the export.
func (j *Journal) snapshot() ([]Entry, []diskSnapshot, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	ring := mergeMemoryEntries(j.pending, j.ring)
	if j.opt.File == "" {
		return ring, nil, nil
	}
	var files []diskSnapshot
	for i, path := range []string{j.opt.File + ".1", j.opt.File} {
		f, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err == nil {
			var st os.FileInfo
			st, err = f.Stat()
			if err == nil {
				file := diskSnapshot{File: f, size: st.Size(), storage: savedActive}
				if i == 0 {
					file.storage = savedBackup
				}
				files = append(files, file)
				continue
			}
			f.Close()
		}
		closeSnapshots(files)
		return nil, nil, err
	}
	return ring, files, nil
}

func closeSnapshots(files []diskSnapshot) {
	for _, f := range files {
		f.Close()
	}
}

// mergeMemoryEntries combines buffered pending entries and live ring entries
// in ascending ID order, excluding panel-only diagnostics. When an ID exists in
// both slices, the ring copy wins because it carries the latest deduped state.
func mergeMemoryEntries(pending, ring []Entry) []Entry {
	out := make([]Entry, 0, len(ring)+len(pending))
	pi, ri := 0, 0
	for pi < len(pending) && ri < len(ring) {
		if pending[pi].connectionSource.IsValid() {
			pi++
			continue
		}
		if ring[ri].connectionSource.IsValid() {
			ri++
			continue
		}
		switch {
		case pending[pi].ID < ring[ri].ID:
			out = append(out, pending[pi])
			pi++
		case pending[pi].ID > ring[ri].ID:
			out = append(out, ring[ri])
			ri++
		default:
			out = append(out, ring[ri])
			pi++
			ri++
		}
	}
	for ; pi < len(pending); pi++ {
		if !pending[pi].connectionSource.IsValid() {
			out = append(out, pending[pi])
		}
	}
	for ; ri < len(ring); ri++ {
		if !ring[ri].connectionSource.IsValid() {
			out = append(out, ring[ri])
		}
	}
	return out
}

// Visit reads exportable history without holding the journal lock during
// callbacks. Panel-only diagnostics are omitted. Records are emitted in ID
// order unless a recovered backup overlaps with the active file. A memory copy
// of a disk record supplies its newer count; unrelated live and disk records
// with the same ID are both emitted.
func (j *Journal) Visit(emit func(Entry) error) error {
	ring, files, err := j.snapshot()
	if err != nil {
		return err
	}
	defer closeSnapshots(files)

	for _, f := range files {
		err := visitEntries(io.NewSectionReader(f.File, 0, f.size), func(e Entry) error {
			return mergeJournalEntry(&ring, e, f.storage, emit)
		})
		if err != nil {
			return err
		}
	}
	for _, e := range ring {
		if err := emit(e); err != nil {
			return err
		}
	}
	return nil
}

// mergeJournalEntry emits pending memory records up to the next disk ID.
func mergeJournalEntry(pending *[]Entry, disk Entry, storage entryStorage, emit func(Entry) error) error {
	ring := *pending
	for i, memory := range ring {
		// While visiting the backup, keep saved active-file records pending.
		// The active file may have reused IDs from a previously unreadable backup.
		if memory.ID > disk.ID || (storage == savedBackup && memory.storage == savedActive) {
			break
		}
		*pending = ring[i+1:]
		if memory.ID == disk.ID {
			if memory.storage == storage {
				return emit(memory)
			}
			if err := emit(disk); err != nil {
				return err
			}
			return emit(memory)
		}
		if err := emit(memory); err != nil {
			return err
		}
	}
	return emit(disk)
}

// visitEntries ignores malformed or oversized records and keeps reading later
// entries. A filesystem error still stops the export.
func visitEntries(input io.Reader, emit func(Entry) error) error {
	reader := bufio.NewReaderSize(input, 64<<10)
	for {
		raw, err := readJournalLine(reader)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		var e Entry
		if len(raw) > 0 && json.Unmarshal(raw, &e) == nil {
			if err := emit(e); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

// readJournalLine drains oversized lines while bounding memory use. Typical
// records fit the reader buffer and do not need a separate allocation.
func readJournalLine(reader *bufio.Reader) ([]byte, error) {
	const maxRecord = 1 << 20
	part, err := reader.ReadSlice('\n')
	if !errors.Is(err, bufio.ErrBufferFull) {
		return part, err
	}
	raw := slices.Clone(part)
	for errors.Is(err, bufio.ErrBufferFull) {
		part, err = reader.ReadSlice('\n')
		if len(raw)+len(part) > maxRecord {
			raw = nil
		}
		if raw != nil {
			raw = append(raw, part...)
		}
	}
	return raw, err
}
