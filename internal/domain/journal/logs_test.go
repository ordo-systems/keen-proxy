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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadSingBoxOversizedLineResumesAndSkipsMirror(t *testing.T) {
	j := New(Options{})
	oversized := strings.Repeat("x", (256<<10)+1024)
	normal := "+0300 2026-11-05 23:24:50 WARN [1234 5ms] outbound/fi: recovered after long line\n"
	in := oversized + "\n" + normal

	var mirror bytes.Buffer
	ReadSingBox(strings.NewReader(in), j, &mirror)

	entries := j.Find(Query{}, nil).Entries
	require.Len(t, entries, 2, "expected 2 journal entries (warning + diagnostic)")
	// Find returns newest-first: entries[0] is normal WARN, entries[1] is oversized diagnostic.
	require.Equal(t, "sing-box", entries[0].Source)
	require.Equal(t, "WARN", entries[0].Level)
	require.Equal(t, "outbound/fi: recovered after long line", entries[0].Message)
	require.Equal(t, "keenproxy", entries[1].Source)
	require.Equal(t, "WARN", entries[1].Level)
	require.Contains(t, entries[1].Message, "exceeded")
	require.Equal(t, normal, mirror.String(), "mirror must contain only the normal line")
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
	require.Len(t, entries, 2, "expected 1 rate-limited diagnostic + 1 normal entry")
	require.Equal(t, "sing-box", entries[0].Source)
	require.Equal(t, "still alive", entries[0].Message)
	require.Equal(t, "keenproxy", entries[1].Source)
	require.Equal(t, "WARN", entries[1].Level)
	require.Equal(t, "WARN still alive\n", mirror.String())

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
	require.Len(t, entries2, 2, "expected 2 rate-limited diagnostics across two windows")
	require.Contains(t, entries2[0].Message, "2 earlier", "expected suppressed count in second diagnostic")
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
	require.Len(t, entries, 2, "expected 2 entries after recoverable errors")
	require.Equal(t, "ERROR", entries[0].Level)
	require.Equal(t, "second line", entries[0].Message)
	require.Equal(t, "WARN", entries[1].Level)
	require.Equal(t, "first line", entries[1].Message)
	require.Equal(t, "WARN first line\nERROR second line\n", mirror.String())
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
	_, err := io.WriteString(pw, "WARN before failure\n")
	require.NoError(t, err, "first write failed")

	// Next write must fail with io.ErrClosedPipe rather than blocking forever.
	writeErrCh := make(chan error, 1)
	go func() {
		_, err := io.WriteString(pw, "WARN after failure\n")
		writeErrCh <- err
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		require.Fail(t, "ReadSingBox did not exit after terminal read error")
	}

	select {
	case err := <-writeErrCh:
		require.ErrorIs(t, err, io.ErrClosedPipe)
	case <-time.After(2 * time.Second):
		require.Fail(t, "pipe writer remained blocked after ReadSingBox terminal error")
	}

	entries := j.Find(Query{}, nil).Entries
	require.Len(t, entries, 2, "expected 2 entries (first WARN + terminal ERROR)")
	require.Equal(t, "keenproxy", entries[0].Source)
	require.Equal(t, "ERROR", entries[0].Level)
	require.Contains(t, entries[0].Message, "stopped")
	require.Equal(t, "sing-box", entries[1].Source)
	require.Equal(t, "before failure", entries[1].Message)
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

	require.Equal(t, 3, sleeps, "expected 3 retry sleeps before giving up")
	require.True(t, r.closed, "expected reader to be closed after terminal error")
	entries := j.Find(Query{}, nil).Entries
	require.Len(t, entries, 1)
	require.Equal(t, "keenproxy", entries[0].Source)
	require.Equal(t, "ERROR", entries[0].Level)
	require.Contains(t, entries[0].Message, "persistent read error")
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
	require.Len(t, entries, 3, "expected 3 entries (exact + oversized warn + tail)")
	require.Equal(t, "sing-box", entries[0].Source)
	require.Equal(t, "tail", entries[0].Message)
	require.Equal(t, "keenproxy", entries[1].Source)
	require.Equal(t, "WARN", entries[1].Level)
	require.Equal(t, "sing-box", entries[2].Source)
	require.Equal(t, "WARN", entries[2].Level)
	require.Equal(t, strings.Repeat("a", 27), entries[2].Message)
	require.Equal(t, exact+"\nINFO tail\n", mirror.String())
}

func TestRecordSingBoxLineDetachesParsedSubstrings(t *testing.T) {
	j := New(Options{})
	line := "+0300 2026-11-05 23:24:50 WARN [" + strings.Repeat("c", 64<<10) + "] short message"
	recordSingBoxLine(line, j, nil, time.Now())

	j.mu.Lock()
	ringLen := len(j.ring)
	var stored Entry
	if ringLen == 1 {
		stored = j.ring[0]
	}
	j.mu.Unlock()
	require.Equal(t, 1, ringLen, "ring entry count")

	require.Equal(t, "WARN", stored.Level)
	require.Equal(t, "short message", stored.Message)

	lineStart := uintptr(unsafe.Pointer(unsafe.StringData(line)))
	lineEnd := lineStart + uintptr(len(line))
	for name, s := range map[string]string{
		"Level":   stored.Level,
		"Message": stored.Message,
	} {
		ptr := uintptr(unsafe.Pointer(unsafe.StringData(s)))
		assert.False(t, ptr >= lineStart && ptr < lineEnd, "stored %s shares backing array with input line (ptr=%#x in [%#x, %#x))", name, ptr, lineStart, lineEnd)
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
