package journal

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Handler mirrors slog records into the system journal.
type Handler struct {
	slog.Handler
	J      *Journal
	attrs  []slog.Attr
	groups string
}

// NewHandler wraps an existing slog handler with system-journal mirroring.
func NewHandler(next slog.Handler, j *Journal) *Handler {
	return &Handler{Handler: next, J: j}
}

func (j *Journal) debugEnabled() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.logLevel == "debug"
}

// Enabled lets the journal opt into debug without changing the console threshold.
func (h *Handler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.Handler.Enabled(ctx, level) || (level == slog.LevelDebug && h.J.debugEnabled())
}

// Handle keeps routine diagnostics in memory even when file writes are disabled.
func (h *Handler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level >= slog.LevelInfo || h.J.debugEnabled() {
		var b strings.Builder
		b.WriteString(r.Message)
		add := func(a slog.Attr) bool {
			fmt.Fprintf(&b, " %s%s=%v", h.groups, a.Key, a.Value)
			return true
		}
		for _, a := range h.attrs {
			add(a)
		}
		r.Attrs(add)
		h.J.Add(Entry{Time: r.Time, Level: levelName(r.Level), Source: "keenproxy", Message: b.String()})
	}
	if h.Handler.Enabled(ctx, r.Level) {
		return h.Handler.Handle(ctx, r)
	}
	return nil
}

// WithAttrs preserves journal mirroring while adding attributes to the wrapped handler.
func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &Handler{Handler: h.Handler.WithAttrs(attrs), J: h.J, attrs: append(append([]slog.Attr{}, h.attrs...), attrs...), groups: h.groups}
}

// WithGroup preserves journal mirroring while grouping the wrapped handler's attributes.
func (h *Handler) WithGroup(name string) slog.Handler {
	return &Handler{Handler: h.Handler.WithGroup(name), J: h.J, attrs: h.attrs, groups: h.groups + name + "."}
}

func levelName(l slog.Level) string {
	switch {
	case l >= slog.LevelError:
		return "ERROR"
	case l >= slog.LevelWarn:
		return "WARN"
	case l < slog.LevelInfo:
		return "DEBUG"
	}
	return "INFO"
}

// Uncolored sing-box line: "+0300 2026-11-05 23:24:50 WARN [1234 5ms] outbound/fi: …".
var reSingBox = regexp.MustCompile(`^(?:[+-]\d{4} \d{4}-\d\d-\d\d \d\d:\d\d:\d\d )?(TRACE|DEBUG|INFO|WARN|ERROR|FATAL|PANIC)\s+(?:\[[^\]]*\]\s+)?(.*)$`)

// Keep this exact diagnostic in sync with isRemoteQUICCancel in the panel.
var reQUICCancel = regexp.MustCompile(`^connection: connection (upload|download) closed: stream [0-9]+ canceled by remote with error code 0$`)

const (
	singBoxMaxLineBytes      = 256 << 10
	singBoxReadBufBytes      = 16 << 10
	singBoxOversizedWarnRate = time.Minute
	singBoxMaxReadRetries    = 5
	singBoxRetryBaseDelay    = 50 * time.Millisecond
)

type singBoxReaderOptions struct {
	maxLineBytes         int
	readBufBytes         int
	oversizedWarnEvery   time.Duration
	maxConsecutiveErrors int
	retryBaseDelay       time.Duration
	now                  func() time.Time
	sleep                func(time.Duration)
}

func defaultSingBoxReaderOptions() singBoxReaderOptions {
	return singBoxReaderOptions{
		maxLineBytes:         singBoxMaxLineBytes,
		readBufBytes:         singBoxReadBufBytes,
		oversizedWarnEvery:   singBoxOversizedWarnRate,
		maxConsecutiveErrors: singBoxMaxReadRetries,
		retryBaseDelay:       singBoxRetryBaseDelay,
		now:                  time.Now,
		sleep:                time.Sleep,
	}
}

// ReadSingBox reads bounded sing-box log lines until EOF and appends them to j.
// Lines exceeding 256 KiB are drained without retention or mirroring; terminal
// read errors emit a system journal error and close r when it implements
// io.Closer so pipe writers do not block indefinitely.
func ReadSingBox(r io.Reader, j *Journal, mirror io.Writer) {
	readSingBox(r, j, mirror, defaultSingBoxReaderOptions())
}

func readSingBox(r io.Reader, j *Journal, mirror io.Writer, opt singBoxReaderOptions) {
	if opt.maxLineBytes <= 0 {
		opt.maxLineBytes = singBoxMaxLineBytes
	}
	if opt.readBufBytes <= 0 {
		opt.readBufBytes = singBoxReadBufBytes
	}
	if opt.now == nil {
		opt.now = time.Now
	}
	if opt.sleep == nil {
		opt.sleep = time.Sleep
	}

	br := bufio.NewReaderSize(r, opt.readBufBytes)
	var (
		buf             []byte
		discarding      bool
		consecutiveErrs int
		lastWarn        time.Time
		suppressed      int
	)

	warnOversized := func() {
		now := opt.now()
		if !lastWarn.IsZero() && now.Sub(lastWarn) < opt.oversizedWarnEvery {
			suppressed++
			return
		}
		msg := fmt.Sprintf("sing-box log line exceeded %d bytes and was dropped", opt.maxLineBytes)
		if suppressed > 0 {
			msg = fmt.Sprintf("sing-box log line exceeded %d bytes and was dropped (%d earlier oversized lines suppressed)", opt.maxLineBytes, suppressed)
		}
		if j != nil {
			j.Add(Entry{Time: now, Level: "WARN", Source: "keenproxy", Message: msg})
		}
		lastWarn = now
		suppressed = 0
	}

	appendFragment := func(frag []byte) {
		if discarding || len(frag) == 0 {
			return
		}
		if len(buf)+len(frag) > opt.maxLineBytes {
			discarding = true
			buf = nil
			warnOversized()
			return
		}
		buf = append(buf, frag...)
	}

	finishLine := func(frag []byte) {
		if discarding {
			discarding = false
			buf = nil
			return
		}
		var line []byte
		if len(buf) == 0 {
			line = trimCR(frag)
			if len(line) > opt.maxLineBytes {
				warnOversized()
				return
			}
		} else {
			if len(frag) == 0 {
				buf = trimCR(buf)
			} else {
				frag = trimCR(frag)
			}
			if len(buf)+len(frag) > opt.maxLineBytes {
				buf = nil
				warnOversized()
				return
			}
			line = make([]byte, 0, len(buf)+len(frag))
			line = append(line, buf...)
			line = append(line, frag...)
			buf = nil
		}
		recordSingBoxLine(string(line), j, mirror, opt.now())
	}

	for {
		frag, err := br.ReadSlice('\n')
		if err == nil {
			consecutiveErrs = 0
			finishLine(frag[:len(frag)-1])
			continue
		}

		if errors.Is(err, bufio.ErrBufferFull) {
			consecutiveErrs = 0
			appendFragment(frag)
			continue
		}

		if errors.Is(err, io.EOF) {
			if !discarding {
				appendFragment(frag)
				if !discarding && len(buf) > 0 {
					recordSingBoxLine(string(trimCR(buf)), j, mirror, opt.now())
				}
			}
			return
		}

		appendFragment(frag)
		consecutiveErrs++
		if isTerminalReadError(err) || consecutiveErrs > opt.maxConsecutiveErrors {
			if j != nil {
				j.Add(Entry{
					Time:    opt.now(),
					Level:   "ERROR",
					Source:  "keenproxy",
					Message: fmt.Sprintf("sing-box log collection stopped: %v", err),
				})
			}
			if c, ok := r.(io.Closer); ok {
				_ = c.Close()
			}
			return
		}
		if opt.retryBaseDelay > 0 {
			opt.sleep(opt.retryBaseDelay << min(consecutiveErrs-1, 10))
		}
	}
}

func recordSingBoxLine(line string, j *Journal, mirror io.Writer, now time.Time) {
	if mirror != nil {
		fmt.Fprintln(mirror, line)
	}
	level, msg := "INFO", line
	if m := reSingBox.FindStringSubmatch(line); m != nil {
		switch m[1] {
		case "TRACE":
			return
		case "DEBUG":
			if j == nil || !j.debugEnabled() {
				return
			}
			level = "DEBUG"
		case "INFO":
			level = "INFO"
		case "WARN":
			level = "WARN"
		case "ERROR", "FATAL", "PANIC":
			level = "ERROR"
		}
		msg = strings.Clone(m[2])
	}
	if j != nil {
		j.Add(Entry{Time: now, Level: level, Source: "sing-box", Message: msg})
	}
}

func trimCR(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '\r' {
		return b[:len(b)-1]
	}
	return b
}

func isTerminalReadError(err error) bool {
	return errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, io.ErrNoProgress) ||
		errors.Is(err, os.ErrClosed) ||
		errors.Is(err, syscall.EBADF) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.EINVAL)
}
