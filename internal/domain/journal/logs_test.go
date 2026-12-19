package journal

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func TestReadSingBoxOversizedLineResumesAndSkipsMirror(t *testing.T) {
	j := New(Options{})
	oversized := strings.Repeat("x", (256<<10)+1024)
	normal := "+0300 2026-11-05 23:24:50 WARN [1234 5ms] outbound/fi: recovered after long line\n"
	in := oversized + "\n" + normal

	var mirror bytes.Buffer
	ReadSingBox(strings.NewReader(in), j, &mirror)

	entries := j.Find(Query{}, nil).Entries
	if len(entries) != 2 {
		t.Fatalf("expected 2 journal entries (warning + diagnostic), got %d: %+v", len(entries), entries)
	}
	// Find returns newest-first: entries[0] is normal WARN, entries[1] is oversized diagnostic.
	if entries[0].Source != "sing-box" || entries[0].Level != "WARN" || entries[0].Message != "outbound/fi: recovered after long line" {
		t.Fatalf("unexpected normal entry: %+v", entries[0])
	}
	if entries[1].Source != "keenproxy" || entries[1].Level != "WARN" || !strings.Contains(entries[1].Message, "exceeded") {
		t.Fatalf("unexpected oversized diagnostic entry: %+v", entries[1])
	}
	if mirror.String() != normal {
		t.Fatalf("mirror must contain only the normal line, got len=%d content=%q", mirror.Len(), mirror.String())
	}
}

func TestReadSingBoxOversizedLineRateLimited(t *testing.T) {
	j := New(Options{})
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	opt := singBoxReaderOptions{
		maxLineBytes:         64,
		readBufBytes:         16,
		oversizedWarnEvery:   time.Minute,
		maxConsecutiveErrors: 3,
		retryBaseDelay:       0,
		now:                  func() time.Time { return now },
		sleep:                func(time.Duration) {},
	}

	var b strings.Builder
	for range 5 {
		b.WriteString(strings.Repeat("a", 120))
		b.WriteByte('\n')
	}
	b.WriteString("WARN still alive\n")

	var mirror bytes.Buffer
	readSingBox(strings.NewReader(b.String()), j, &mirror, opt)

	entries := j.Find(Query{}, nil).Entries
	if len(entries) != 2 {
		t.Fatalf("expected 1 rate-limited diagnostic + 1 normal entry, got %d: %+v", len(entries), entries)
	}
	if entries[0].Source != "sing-box" || entries[0].Message != "still alive" {
		t.Fatalf("unexpected normal entry: %+v", entries[0])
	}
	if entries[1].Source != "keenproxy" || entries[1].Level != "WARN" {
		t.Fatalf("unexpected diagnostic entry: %+v", entries[1])
	}
	if mirror.String() != "WARN still alive\n" {
		t.Fatalf("unexpected mirror output: %q", mirror.String())
	}

	// Verify that advancing time past the rate-limit window emits a new diagnostic with suppressed count.
	j2 := New(Options{})
	var mu sync.Mutex
	cur := now
	r := &stepReader{
		steps: []readStep{
			{data: strings.Repeat("b", 120) + "\n"},
			{data: strings.Repeat("c", 120) + "\n"},
			{data: strings.Repeat("d", 120) + "\n"},
			{onRead: func() {
				mu.Lock()
				cur = cur.Add(2 * time.Minute)
				mu.Unlock()
			}, data: strings.Repeat("e", 120) + "\n"},
		},
	}
	opt.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	readSingBox(r, j2, nil, opt)

	entries2 := j2.Find(Query{}, nil).Entries
	if len(entries2) != 2 {
		t.Fatalf("expected 2 rate-limited diagnostics across two windows, got %d: %+v", len(entries2), entries2)
	}
	if !strings.Contains(entries2[0].Message, "2 earlier") {
		t.Fatalf("expected suppressed count in second diagnostic, got: %q", entries2[0].Message)
	}
}

func TestReadSingBoxRecoverableReadErrorRetriesAndResumes(t *testing.T) {
	j := New(Options{})
	r := &stepReader{
		steps: []readStep{
			{err: syscall.EINTR},
			{data: "WARN first "},
			{err: syscall.EAGAIN},
			{data: "line\n"},
			{err: errors.New("temporary hiccup")},
			{data: "ERROR second line\n"},
		},
	}

	var mirror bytes.Buffer
	opt := singBoxReaderOptions{
		maxLineBytes:         256,
		readBufBytes:         32,
		oversizedWarnEvery:   time.Minute,
		maxConsecutiveErrors: 3,
		retryBaseDelay:       0,
		now:                  time.Now,
		sleep:                func(time.Duration) {},
	}
	readSingBox(r, j, &mirror, opt)

	entries := j.Find(Query{}, nil).Entries
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries after recoverable errors, got %d: %+v", len(entries), entries)
	}
	if entries[0].Level != "ERROR" || entries[0].Message != "second line" {
		t.Fatalf("unexpected second entry: %+v", entries[0])
	}
	if entries[1].Level != "WARN" || entries[1].Message != "first line" {
		t.Fatalf("unexpected first entry: %+v", entries[1])
	}
	if got, want := mirror.String(), "WARN first line\nERROR second line\n"; got != want {
		t.Fatalf("mirror = %q, want %q", got, want)
	}
}

func TestReadSingBoxTerminalReadErrorUnblocksPipeWriter(t *testing.T) {
	j := New(Options{})
	pr, pw := io.Pipe()
	defer pw.Close()

	failing := &failAfterFirstLinePipe{
		PipeReader: pr,
		err:        syscall.EBADF,
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		ReadSingBox(failing, j, nil)
	}()

	// First write succeeds and is read; subsequent read hits terminal EBADF and closes pr.
	if _, err := io.WriteString(pw, "WARN before failure\n"); err != nil {
		t.Fatalf("first write failed: %v", err)
	}

	// Next write must fail with io.ErrClosedPipe rather than blocking forever.
	writeErrCh := make(chan error, 1)
	go func() {
		_, err := io.WriteString(pw, "WARN after failure\n")
		writeErrCh <- err
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ReadSingBox did not exit after terminal read error")
	}

	select {
	case err := <-writeErrCh:
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("expected io.ErrClosedPipe for pipe writer, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pipe writer remained blocked after ReadSingBox terminal error")
	}

	entries := j.Find(Query{}, nil).Entries
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries (first WARN + terminal ERROR), got %d: %+v", len(entries), entries)
	}
	if entries[0].Source != "keenproxy" || entries[0].Level != "ERROR" || !strings.Contains(entries[0].Message, "stopped") {
		t.Fatalf("unexpected terminal diagnostic: %+v", entries[0])
	}
	if entries[1].Source != "sing-box" || entries[1].Message != "before failure" {
		t.Fatalf("unexpected first entry: %+v", entries[1])
	}
}

func TestReadSingBoxPersistentErrorExhaustsRetries(t *testing.T) {
	j := New(Options{})
	var sleeps int
	r := &alwaysErrReader{err: errors.New("persistent read error")}

	opt := singBoxReaderOptions{
		maxLineBytes:         256,
		readBufBytes:         32,
		oversizedWarnEvery:   time.Minute,
		maxConsecutiveErrors: 3,
		retryBaseDelay:       time.Millisecond,
		now:                  time.Now,
		sleep:                func(time.Duration) { sleeps++ },
	}
	readSingBox(r, j, nil, opt)

	if sleeps != 3 {
		t.Fatalf("expected 3 retry sleeps before giving up, got %d", sleeps)
	}
	if !r.closed {
		t.Fatal("expected reader to be closed after terminal error")
	}
	entries := j.Find(Query{}, nil).Entries
	if len(entries) != 1 || entries[0].Source != "keenproxy" || entries[0].Level != "ERROR" || !strings.Contains(entries[0].Message, "persistent read error") {
		t.Fatalf("unexpected entries: %+v", entries)
	}
}

func TestReadSingBoxLineLimitBoundary(t *testing.T) {
	j := New(Options{})
	opt := singBoxReaderOptions{
		maxLineBytes:         32,
		readBufBytes:         16,
		oversizedWarnEvery:   time.Minute,
		maxConsecutiveErrors: 3,
		retryBaseDelay:       0,
		now:                  time.Now,
		sleep:                func(time.Duration) {},
	}
	exact := "WARN " + strings.Repeat("a", 27)   // 32 bytes total
	tooLong := "WARN " + strings.Repeat("b", 28) // 33 bytes total
	in := exact + "\r\n" + tooLong + "\n" + "INFO tail"

	var mirror bytes.Buffer
	readSingBox(strings.NewReader(in), j, &mirror, opt)

	entries := j.Find(Query{}, nil).Entries
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries (exact + oversized warn + tail), got %d: %+v", len(entries), entries)
	}
	if entries[0].Source != "sing-box" || entries[0].Message != "tail" {
		t.Fatalf("unexpected tail entry: %+v", entries[0])
	}
	if entries[1].Source != "keenproxy" || entries[1].Level != "WARN" {
		t.Fatalf("unexpected oversized diagnostic: %+v", entries[1])
	}
	if entries[2].Source != "sing-box" || entries[2].Level != "WARN" || entries[2].Message != strings.Repeat("a", 27) {
		t.Fatalf("unexpected exact-limit entry: %+v", entries[2])
	}
	if got, want := mirror.String(), exact+"\nINFO tail\n"; got != want {
		t.Fatalf("mirror = %q, want %q", got, want)
	}
}

func TestRecordSingBoxLineDetachesParsedSubstrings(t *testing.T) {
	j := New(Options{})
	line := "+0300 2026-11-05 23:24:50 WARN [" + strings.Repeat("c", 64<<10) + "] short message"
	recordSingBoxLine(line, j, nil, time.Now())

	j.mu.Lock()
	if len(j.ring) != 1 {
		j.mu.Unlock()
		t.Fatalf("ring has %d entries, want 1", len(j.ring))
	}
	stored := j.ring[0]
	j.mu.Unlock()

	if stored.Level != "WARN" || stored.Message != "short message" {
		t.Fatalf("stored entry = %+v, want Level=WARN Message=%q", stored, "short message")
	}

	lineStart := uintptr(unsafe.Pointer(unsafe.StringData(line)))
	lineEnd := lineStart + uintptr(len(line))
	for name, s := range map[string]string{
		"Level":   stored.Level,
		"Message": stored.Message,
	} {
		ptr := uintptr(unsafe.Pointer(unsafe.StringData(s)))
		if ptr >= lineStart && ptr < lineEnd {
			t.Errorf("stored %s shares backing array with input line (ptr=%#x in [%#x, %#x))", name, ptr, lineStart, lineEnd)
		}
	}
}

type readStep struct {
	data   string
	err    error
	onRead func()
}

type stepReader struct {
	steps []readStep
	idx   int
	off   int
}

func (s *stepReader) Read(p []byte) (int, error) {
	for s.idx < len(s.steps) {
		st := &s.steps[s.idx]
		if st.onRead != nil && s.off == 0 {
			st.onRead()
		}
		if len(st.data) > s.off {
			n := copy(p, st.data[s.off:])
			s.off += n
			if s.off >= len(st.data) {
				s.idx++
				s.off = 0
			}
			return n, nil
		}
		s.idx++
		s.off = 0
		if st.err != nil {
			return 0, st.err
		}
	}
	return 0, io.EOF
}

type failAfterFirstLinePipe struct {
	*io.PipeReader
	readOnce bool
	err      error
}

func (f *failAfterFirstLinePipe) Read(p []byte) (int, error) {
	if f.readOnce {
		return 0, f.err
	}
	f.readOnce = true
	return f.PipeReader.Read(p)
}

type alwaysErrReader struct {
	err    error
	closed bool
}

func (a *alwaysErrReader) Read([]byte) (int, error) {
	return 0, a.err
}

func (a *alwaysErrReader) Close() error {
	a.closed = true
	return nil
}
