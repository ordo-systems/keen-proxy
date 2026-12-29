package geoip

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	userAgent = "keenProxy-geoip"
	// CheckInterval is the time between successful freshness checks of one database.
	CheckInterval = 24 * time.Hour
	// maxDownload bounds the HTTP body.
	maxDownload = 200 << 20
)

// maxDatabase bounds the decompressed bytes of one download; tests lower it.
var maxDatabase int64 = 512 << 20

// ErrBusy reports that another update holds the database files.
var ErrBusy = errors.New("IP database update already in progress")

var errTooLarge = errors.New("unpacked database exceeds the size limit")

// These route errors carry trusted diagnostics across the HTTP transport boundary.
var (
	ErrRouteDestination = errors.New("GeoIP download connection cannot dial destination")
	ErrRouteResolver    = errors.New("GeoIP download requires a usable DoH or DoT upstream with an IP address or dns.bootstrap pin")
	errRedirectScheme   = errors.New("IP database redirects require HTTPS")
	errRedirectLimit    = errors.New("too many IP database redirects")
	errHTTPTransport    = errors.New("HTTP transport failed")
)

// State is persisted beside each managed database as <id>.json.
type State struct {
	Source       string    `json:"source"` // Source.Key of the installed file
	URL          string    `json:"url,omitempty"`
	Version      string    `json:"version,omitempty"`
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	Checked      time.Time `json:"checked,omitzero"` // last attempt, successful or not
	Updated      time.Time `json:"updated,omitzero"` // last installation of a new file
	Error        string    `json:"error,omitempty"`
	Failures     int       `json:"failures,omitempty"` // consecutive failed attempts
}

// Next returns when automatic updates should check the database again,
// given the source's check interval.
func (st State) Next(every time.Duration) time.Time {
	if st.Checked.IsZero() {
		return time.Time{}
	}
	if st.Failures > 0 {
		return st.Checked.Add(min(Backoff(st.Failures), every))
	}
	return st.Checked.Add(every)
}

// Backoff doubles the retry delay after each failure: 10 min, 20 min, … up to 6 h.
func Backoff(failures int) time.Duration {
	d := 10 * time.Minute
	for i := 1; i < failures && d < 6*time.Hour; i++ {
		d *= 2
	}
	return min(d, 6*time.Hour)
}

// NewClient follows at most five HTTPS-only redirects without sending Referer.
func NewClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		r.Header.Del("Referer")
		if r.URL.Scheme != "https" {
			return errRedirectScheme
		}
		if len(via) > 5 {
			return errRedirectLimit
		}
		return nil
	}}
}

// Store keeps downloaded databases and their state in Dir. Callers serialize
// Update calls for one Store; see TryLock.
type Store struct {
	Dir    string
	Client *http.Client
	Now    func() time.Time // nil selects time.Now
	busy   chan struct{}
}

// NewStore creates a store with a bounded HTTPS-only client.
func NewStore(dir string) *Store {
	return &Store{Dir: dir, Client: NewClient(5 * time.Minute), busy: make(chan struct{}, 1)}
}

// TryLock reserves the store for one updater; Unlock releases it.
func (s *Store) TryLock() bool {
	select {
	case s.busy <- struct{}{}:
		return true
	default:
		return false
	}
}

// Unlock releases a reservation taken by TryLock.
func (s *Store) Unlock() { <-s.busy }

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Path returns the managed MMDB location for a database ID.
func (s *Store) Path(id string) string { return filepath.Join(s.Dir, id+".mmdb") }

func (s *Store) statePath(id string) string { return filepath.Join(s.Dir, id+".json") }

// State loads saved metadata; a missing or unreadable file yields the zero State.
func (s *Store) State(id string) State {
	var st State
	if raw, err := os.ReadFile(s.statePath(id)); err == nil {
		_ = json.Unmarshal(raw, &st)
	}
	// Older releases copied full request URLs into status diagnostics.
	if strings.Contains(st.Error, "://") {
		st.Error = "Previous IP database download failed"
	}
	return st
}

func (s *Store) saveState(id string, st State) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	// State holds custom source URLs, which may embed access tokens.
	tmp := s.statePath(id) + ".tmp"
	os.Remove(tmp)
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.statePath(id))
}

// Due reports whether automatic updates should check the database now: it
// is missing, belongs to another source, or its check interval elapsed.
func (s *Store) Due(id string, src Source) bool {
	st := s.State(id)
	switch {
	case st.Source != src.Key():
		return true
	case st.Failures > 0:
		// Respect the retry backoff even while no usable file exists.
		return !s.now().Before(st.Next(Interval(src)))
	case !valid(s.Path(id)):
		return true
	}
	return !s.now().Before(st.Next(Interval(src)))
}

// UpdateOptions selects an attempt-scoped transport and publication guard.
type UpdateOptions struct {
	// OpenClient supplies the same client for metadata and assets. A route
	// setup error is recorded like a failed fetch. Nil uses the Store client.
	// It must only capture transport state, not perform network I/O.
	OpenClient func() (*http.Client, error)
	// Publish runs commit under the caller's configuration lock after checking
	// that the attempt is still current. Rejecting commit leaves both files alone.
	Publish func(commit func() error) error
}

// Update checks a source and installs a newer database when one is available.
// It reports whether the installed file changed. Failed attempts retain the
// previous database and record backoff; superseded attempts publish nothing.
// If the database was installed but saving its state failed, both changed
// and an error are returned so the caller still reloads the new file.
func (s *Store) Update(ctx context.Context, id string, src Source, opt UpdateOptions) (bool, error) {
	if err := context.Cause(ctx); err != nil {
		return false, err
	}
	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		return false, err
	}
	st := s.State(id)
	if st.Source != src.Key() {
		st = State{Source: src.Key()}
	}
	client := s.Client
	var attemptErr error
	if opt.OpenClient != nil {
		client, attemptErr = opt.OpenClient()
	}
	if attemptErr == nil && client == nil {
		attemptErr = errors.New("IP database HTTP client is unavailable")
	}
	tmp := s.Path(id) + ".tmp"
	prior := st
	var staged bool
	if attemptErr == nil {
		var have bool
		have, attemptErr = validTree(ctx, s.Path(id))
		if attemptErr == nil {
			staged, attemptErr = s.update(ctx, client, tmp, src, &st, have)
		}
	}
	if staged {
		defer os.Remove(tmp)
	}
	var changed bool
	commit := func() error {
		if err := context.Cause(ctx); err != nil {
			return err
		}
		if staged {
			if err := os.Rename(tmp, s.Path(id)); err != nil {
				st, attemptErr = prior, err
			} else {
				changed = true
			}
		}
		st.Checked = s.now()
		if attemptErr != nil {
			st.Error = attemptErr.Error()
			st.Failures++
		} else {
			st.Error, st.Failures = "", 0
		}
		if err := s.saveState(id, st); attemptErr == nil {
			return err
		}
		return attemptErr
	}
	var err error
	if opt.Publish != nil {
		err = opt.Publish(commit)
	} else {
		err = commit()
	}
	return changed, err
}

func (s *Store) update(ctx context.Context, client *http.Client, tmp string, src Source, st *State, have bool) (bool, error) {
	arts, err := src.Resolve(ctx, client, s.now())
	if err != nil {
		return false, err
	}
	var errs []error
	for _, a := range arts {
		if err := context.Cause(ctx); err != nil {
			return false, err
		}
		if have && a.Version != "" && a.Version == st.Version {
			return false, nil
		}
		changed, err := s.fetch(ctx, client, tmp, a, st, have)
		if err == nil {
			return changed, nil
		}
		errs = append(errs, err)
	}
	return false, errors.Join(errs...)
}

// fetch downloads one artifact to tmp and verifies it before publication.
func (s *Store) fetch(ctx context.Context, client *http.Client, tmp string, a Artifact, st *State, have bool) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.Hostname() == "" {
		return false, errors.New("IP database download requires a valid HTTPS URL")
	}
	req.Header.Set("User-Agent", userAgent)
	if have && a.URL == st.URL {
		if st.ETag != "" {
			req.Header.Set("If-None-Match", st.ETag)
		}
		if st.LastModified != "" {
			req.Header.Set("If-Modified-Since", st.LastModified)
		}
	}
	res, err := client.Do(req)
	if err != nil {
		return false, fmt.Errorf("IP database request: %w", safeHTTPError(err))
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotModified && have {
		return false, nil
	}
	if res.StatusCode != http.StatusOK {
		return false, fmt.Errorf("IP database request: HTTP %d", res.StatusCode)
	}
	if err := s.receive(ctx, httpBodyReader{res.Body}, a.SHA256, tmp); err != nil {
		os.Remove(tmp)
		return false, err
	}
	st.URL, st.Version = a.URL, a.Version
	st.ETag, st.LastModified = res.Header.Get("ETag"), res.Header.Get("Last-Modified")
	st.Updated = s.now()
	return true, nil
}

// safeHTTPError keeps only known diagnostics. Neither url.Error.URL nor an
// underlying transport error's arbitrary text is safe to put in update state.
func safeHTTPError(err error) error {
	for _, safe := range []error{
		context.Canceled, context.DeadlineExceeded, io.ErrUnexpectedEOF,
		errRedirectScheme, errRedirectLimit, ErrRouteDestination, ErrRouteResolver,
	} {
		if errors.Is(err, safe) {
			return safe
		}
	}
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		return os.ErrDeadlineExceeded
	}
	return errHTTPTransport
}

// httpBodyReader sanitizes transport errors before they reach a parser or disk copy.
type httpBodyReader struct{ io.Reader }

func (r httpBodyReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		err = fmt.Errorf("read HTTP response: %w", safeHTTPError(err))
	}
	return n, err
}

// receive stores the body as a validated MMDB at path, verifying the digest of
// the downloaded bytes and unpacking gzip, a tar.gz archive or a ZIP archive
// when present.
func (s *Store) receive(ctx context.Context, body io.Reader, digest, path string) error {
	raw := path + ".download"
	defer os.Remove(raw)
	f, err := os.Create(raw)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(contextReader{ctx, body}, maxDownload+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n > maxDownload {
		return fmt.Errorf("file exceeds %d MiB", maxDownload>>20)
	}
	if got := hex.EncodeToString(h.Sum(nil)); digest != "" && got != digest {
		return fmt.Errorf("checksum mismatch: got %s, want %s", got, digest)
	}
	if err := unpack(ctx, raw, path); err != nil {
		return err
	}
	db, err := Open(path)
	if err != nil {
		return fmt.Errorf("file is not MMDB: %w", err)
	}
	defer db.Close()
	if err := db.CheckTree(ctx); err != nil {
		return err
	}
	ok, err := db.hasCountries(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("database has no country.iso_code field")
	}
	return nil
}

// unpack copies src to dst, decompressing gzip and extracting the first .mmdb
// file from a tar or ZIP archive. Plain files are copied unchanged.
func unpack(ctx context.Context, src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	// ZIP archives are read from the end (central directory), so they need the
	// file itself rather than the sequential reader below.
	var magic [4]byte
	if n, _ := in.ReadAt(magic[:], 0); n == 4 && bytes.Equal(magic[:], []byte("PK\x03\x04")) {
		return unpackZip(ctx, src, dst)
	}
	var r io.Reader = bufio.NewReader(contextReader{ctx, in})
	if head, _ := r.(*bufio.Reader).Peek(2); bytes.Equal(head, []byte{0x1f, 0x8b}) {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return err
		}
		defer gz.Close()
		// Bound all decompressed bytes, including tar entries skipped below.
		r = bufio.NewReader(&capReader{r: contextReader{ctx, gz}, n: maxDatabase})
	}
	if head, _ := r.(*bufio.Reader).Peek(262); len(head) == 262 && string(head[257:262]) == "ustar" {
		tr := tar.NewReader(r)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				return errors.New("archive contains no .mmdb file")
			}
			if err != nil {
				return err
			}
			if h.Typeflag == tar.TypeReg && strings.HasSuffix(h.Name, ".mmdb") {
				r = tr
				break
			}
		}
	}
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(r, maxDatabase+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > maxDatabase {
		err = errTooLarge
	}
	return err
}

// unpackZip extracts the first .mmdb file of a ZIP archive, such as the
// IP2Location LITE MMDB downloads, bounded by maxDatabase.
func unpackZip(ctx context.Context, src, dst string) error {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return fmt.Errorf("read ZIP archive: %w", err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if !f.Mode().IsRegular() || !strings.HasSuffix(strings.ToLower(f.Name), ".mmdb") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		defer rc.Close()
		out, err := os.Create(dst)
		if err != nil {
			return err
		}
		n, err := io.Copy(out, io.LimitReader(contextReader{ctx, rc}, maxDatabase+1))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err == nil && n > maxDatabase {
			err = errTooLarge
		}
		return err
	}
	return errors.New("archive contains no .mmdb file")
}

// contextReader stops copying or decompressing a superseded download.
type contextReader struct {
	ctx context.Context
	io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := context.Cause(r.ctx); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

// capReader fails with errTooLarge once more than n bytes are requested.
type capReader struct {
	r io.Reader
	n int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.n <= 0 {
		return 0, errTooLarge
	}
	p = p[:min(int64(len(p)), c.n)]
	n, err := c.r.Read(p)
	c.n -= int64(n)
	return n, err
}

// valid reports whether path holds a readable MMDB.
func valid(path string) bool {
	db, err := Open(path)
	if err != nil {
		return false
	}
	db.Close()
	return true
}

// validTree reports whether path holds a readable MMDB whose search tree passes
// CheckTree. Context cancellation is returned as an error instead of treating
// the file as missing.
func validTree(ctx context.Context, path string) (bool, error) {
	if ctx.Err() != nil {
		return false, context.Cause(ctx)
	}
	db, err := Open(path)
	if err != nil {
		return false, nil
	}
	defer db.Close()
	if err := db.CheckTree(ctx); err != nil {
		if ctx.Err() != nil {
			return false, err
		}
		return false, nil
	}
	return true, nil
}

// Prune removes managed files of databases that are no longer configured.
// Only IDs with a state file written by this store are touched.
func (s *Store) Prune(keep map[string]bool) {
	entries, _ := os.ReadDir(s.Dir)
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || keep[id] {
			continue
		}
		os.Remove(s.Path(id))
		os.Remove(s.statePath(id))
	}
}
