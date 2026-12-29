package geoip_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	. "github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip/geoiptest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testNets = map[string]string{
	"77.88.0.0/18":     "RU",
	"5.255.255.0/24":   "RU",
	"8.8.8.0/24":       "US",
	"2a02:6b8::/32":    "RU",
	"185.199.108.0/22": "NL",
}

func writeDB(t *testing.T, nets map[string]string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.mmdb")
	require.NoError(t, geoiptest.WriteTestDB(p, nets))
	return p
}

func testDB(t *testing.T) string { return writeDB(t, testNets) }

func openDB(t *testing.T, path string) *DB {
	t.Helper()
	db, err := Open(path)
	require.NoError(t, err)
	return db
}

func gzipped(raw []byte) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write(raw)
	w.Close()
	return b.Bytes()
}

func prefixes(p []netip.Prefix) string {
	var s []string
	for _, x := range p {
		s = append(s, x.String())
	}
	return strings.Join(s, ",")
}

func TestLookupAndPrefixes(t *testing.T) {
	db := openDB(t, testDB(t))
	defer db.Close()
	for ip, want := range map[string]string{"77.88.8.8": "RU", "8.8.8.8": "US", "1.1.1.1": "", "::ffff:5.255.255.242": "RU", "2a02:6b8::1": "RU"} {
		assert.Equal(t, want, db.Country(netip.MustParseAddr(ip)), "Country(%s)", ip)
	}
	p, err := db.Prefixes([]string{"ru", "NL"})
	require.NoError(t, err)
	assert.Equal(t, "5.255.255.0/24,77.88.0.0/18,2a02:6b8::/32", prefixes(p["RU"]))
	assert.Len(t, p["NL"], 1)
	assert.Nil(t, p["US"])
}

// The first database that knows an address decides its country, both for
// lookups and for the generated country prefixes.
func TestSetPriority(t *testing.T) {
	primary := openDB(t, writeDB(t, map[string]string{"10.0.0.0/24": "RU", "10.0.2.0/24": "DE"}))
	secondary := openDB(t, writeDB(t, map[string]string{"10.0.0.0/22": "FI", "10.0.4.0/24": "RU"}))
	set := NewSet(Member{ID: "a", DB: primary}, Member{ID: "b", DB: secondary})
	defer set.Close()
	for ip, want := range map[string]string{"10.0.0.1": "RU/a", "10.0.1.1": "FI/b", "10.0.2.1": "DE/a", "10.0.4.1": "RU/b", "10.0.9.1": "/"} {
		cc, id := set.Country(netip.MustParseAddr(ip))
		assert.Equal(t, want, cc+"/"+id, "Country(%s)", ip)
	}
	p, err := set.Prefixes([]string{"RU", "FI", "DE"})
	require.NoError(t, err)
	for cc, want := range map[string]string{"RU": "10.0.0.0/24,10.0.4.0/24", "FI": "10.0.1.0/24,10.0.3.0/24", "DE": "10.0.2.0/24"} {
		assert.Equal(t, want, prefixes(p[cc]), "Prefixes[%s]", cc)
	}
}

// Category labels are unioned across databases rather than prioritized.
func TestSetUnionAndLabels(t *testing.T) {
	a := openDB(t, writeDB(t, map[string]string{"10.0.0.0/24": "RU-BLOCKED", "10.0.2.0/24": "GOOGLE"}))
	b := openDB(t, writeDB(t, map[string]string{"10.0.0.0/23": "RU-BLOCKED", "10.0.2.0/24": "RE-FILTER"}))
	set := NewSet(Member{ID: "a", DB: a}, Member{ID: "b", DB: b})
	defer set.Close()
	p, err := set.Union([]string{"RU-BLOCKED", "RE-FILTER"})
	require.NoError(t, err)
	require.Equal(t, "10.0.0.0/23", prefixes(p["RU-BLOCKED"]))
	require.Equal(t, "10.0.2.0/24", prefixes(p["RE-FILTER"]))
	assert.Equal(t, "GOOGLE,RE-FILTER", strings.Join(set.Labels(netip.MustParseAddr("10.0.2.1")), ","))
}

func TestSourceIntervals(t *testing.T) {
	require.Equal(t, CheckInterval, Interval(URLSource{URL: "https://x"}))
	require.Equal(t, 6*time.Hour, Interval(GitHubRelease{Every: 6 * time.Hour}))
	now := time.Now()
	st := State{Checked: now, Failures: 9}
	assert.Equal(t, now.Add(6*time.Hour), st.Next(6*time.Hour), "failure backoff must not exceed the source interval")
	b, _ := FindBuiltin("runetfreedom-ru")
	assert.Equal(t, KindCategory, b.Kind)
	assert.NotEmpty(t, b.Categories)
	assert.Equal(t, 6*time.Hour, Interval(b.Source))
}

// server serves fixed paths over TLS and counts requests per path.
type server struct {
	*httptest.Server
	files map[string][]byte
	hits  map[string]int
	etag  string
}

func newServer(t *testing.T) *server {
	s := &server{files: map[string][]byte{}, hits: map[string]int{}}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits[r.URL.Path]++
		body, ok := s.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if s.etag != "" {
			if r.Header.Get("If-None-Match") == s.etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", s.etag)
		}
		w.Write(body)
	}))
	t.Cleanup(s.Close)
	return s
}

func newStore(t *testing.T, s *server, now time.Time) *Store {
	st := NewStore(filepath.Join(t.TempDir(), "geoip"))
	st.Client = s.Client()
	st.Now = func() time.Time { return now }
	return st
}

func TestMonthlyURLFallsBackAndSkipsKnownMonth(t *testing.T) {
	raw, _ := os.ReadFile(testDB(t))
	srv := newServer(t)
	// On March 31 the March file is missing; February must be computed
	// correctly even though February has no 31st day.
	srv.files["/db-2026-02.mmdb.gz"] = gzipped(raw)
	store := newStore(t, srv, time.Date(2026, 3, 31, 12, 0, 0, 0, time.UTC))
	src := URLSource{URL: srv.URL + "/db-{month}.mmdb.gz"}
	changed, err := store.Update(context.Background(), "dbip", src, UpdateOptions{})
	require.NoError(t, err)
	require.True(t, changed)
	st := store.State("dbip")
	assert.Equal(t, "month:2026-02", st.Version)
	assert.Equal(t, 0, st.Failures)
	changed, err = store.Update(context.Background(), "dbip", src, UpdateOptions{})
	assert.NoError(t, err)
	assert.False(t, changed)
	assert.Equal(t, 1, srv.hits["/db-2026-02.mmdb.gz"])
	assert.Equal(t, 2, srv.hits["/db-2026-03.mmdb.gz"])
	db := openDB(t, store.Path("dbip"))
	defer db.Close()
	assert.Equal(t, "US", db.Country(netip.MustParseAddr("8.8.8.8")), "database not installed")
}

func releaseJSON(tag, asset, url string, digest string) []byte {
	return fmt.Appendf(nil, `{"tag_name":%q,"assets":[{"name":"other.mmdb","browser_download_url":"https://example.invalid/x"},{"name":%q,"browser_download_url":%q,"digest":%q,"updated_at":"2026-11-05T00:20:17Z"}]}`, tag, asset, url, digest)
}

func TestGitHubReleaseVerifiesDigest(t *testing.T) {
	raw, _ := os.ReadFile(testDB(t))
	sum := sha256.Sum256(raw)
	srv := newServer(t)
	srv.files["/dl/Country.mmdb"] = raw
	srv.files["/repos/o/r/releases/latest"] = releaseJSON("v1", "Country.mmdb", srv.URL+"/dl/Country.mmdb", "sha256:"+hex.EncodeToString(sum[:]))
	store := newStore(t, srv, time.Now())
	src := GitHubRelease{Repo: "o/r", Asset: "Country.mmdb", API: srv.URL}
	changed, err := store.Update(context.Background(), "gh", src, UpdateOptions{})
	require.NoError(t, err)
	require.True(t, changed)
	// The same release digest is not downloaded again.
	changed, err = store.Update(context.Background(), "gh", src, UpdateOptions{})
	require.NoError(t, err)
	require.False(t, changed)
	require.Equal(t, 1, srv.hits["/dl/Country.mmdb"])
	// A tampered asset is rejected and the installed database stays.
	srv.files["/repos/o/r/releases/latest"] = releaseJSON("v2", "Country.mmdb", srv.URL+"/dl/Country.mmdb", "sha256:"+strings.Repeat("0", 64))
	_, err = store.Update(context.Background(), "gh", src, UpdateOptions{})
	require.ErrorContains(t, err, "checksum")
	st := store.State("gh")
	assert.Equal(t, "v1/sha256:"+hex.EncodeToString(sum[:]), st.Version)
	assert.Equal(t, 1, st.Failures)
	assert.NotEmpty(t, st.Error)
	db := openDB(t, store.Path("gh"))
	db.Close()
	// A release without the asset is an error, not an empty database.
	srv.files["/repos/o/r/releases/latest"] = []byte(`{"tag_name":"v3","assets":[]}`)
	_, err = store.Update(context.Background(), "gh", src, UpdateOptions{})
	assert.Error(t, err, "want error: release has no asset")
}

func TestStaticURLUsesConditionalRequests(t *testing.T) {
	raw, _ := os.ReadFile(testDB(t))
	srv := newServer(t)
	srv.etag = `"v1"`
	srv.files["/country.mmdb"] = raw
	store := newStore(t, srv, time.Now())
	src := URLSource{URL: srv.URL + "/country.mmdb"}
	changed, err := store.Update(context.Background(), "c", src, UpdateOptions{})
	require.NoError(t, err)
	require.True(t, changed)
	changed, err = store.Update(context.Background(), "c", src, UpdateOptions{})
	require.NoError(t, err)
	require.False(t, changed)
	assert.Equal(t, `"v1"`, store.State("c").ETag)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGeoRedirectOmitsReferer(t *testing.T) {
	raw, err := os.ReadFile(testDB(t))
	require.NoError(t, err)
	const first = "https://geo.example/db"
	const second = "https://geo.example/next"
	const final = "https://mirror.example/db"
	var requests []string
	store := NewStore(t.TempDir())
	store.Client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		assert.Empty(t, r.Header.Values("Referer"), "request to %s sent a Referer header", r.URL)
		target := r.URL.String()
		requests = append(requests, target)
		switch target {
		case first:
			return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"/next"}}, Body: http.NoBody}, nil
		case second:
			return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {final}}, Body: http.NoBody}, nil
		case final:
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		default:
			require.Failf(t, "unexpected request", "unexpected request to %s", target)
			return nil, nil
		}
	})
	changed, err := store.Update(t.Context(), "db", URLSource{URL: first}, UpdateOptions{})
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, []string{first, second, final}, requests)
	got, err := os.ReadFile(store.Path("db"))
	require.NoError(t, err)
	require.Equal(t, raw, got, "redirected database was not installed intact")
}

func TestGeoDownloadDiagnosticOmitsURLs(t *testing.T) {
	const artifact = "https://geo.example/fixture-path-value?fixture-query-value"
	const transportURL = "https://transport.example/fixture-transport-value"
	source := URLSource{URL: artifact}
	tests := []struct {
		name        string
		src         Source
		response    *http.Response
		transport   error
		wantMessage string
		wantCause   error
	}{
		{
			name: "invalid URL", src: URLSource{URL: "http://geo.example/fixture-path-value?fixture-query-value"},
			wantMessage: "valid HTTPS URL",
		},
		{
			name: "HTTP status", src: source, response: &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody},
			wantMessage: "HTTP 404",
		},
		{
			name: "redirect scheme", src: source,
			response:    &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"http://transport.example/fixture-transport-value"}}, Body: http.NoBody},
			wantMessage: "redirects require HTTPS",
		},
		{
			name: "transport", src: source, transport: &url.Error{Op: "Get", URL: transportURL, Err: errors.New("offline")},
			wantMessage: "HTTP transport failed",
		},
		{
			name: "timeout", src: source, transport: &net.DNSError{Err: transportURL, IsTimeout: true},
			wantMessage: "timeout", wantCause: os.ErrDeadlineExceeded,
		},
		{
			name: "canceled", src: source, transport: fmt.Errorf("%s: %w", transportURL, context.Canceled),
			wantMessage: "context canceled", wantCause: context.Canceled,
		},
		{
			name: "body read", src: source,
			response:    &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(iotest.ErrReader(errors.New(transportURL)))},
			wantMessage: "read HTTP response",
		},
		{
			name: "release metadata", src: GitHubRelease{Repo: "o/r", Asset: "Country.mmdb"},
			transport:   &url.Error{Op: "Get", URL: transportURL, Err: errors.New("offline")},
			wantMessage: "HTTP transport failed",
		},
		{
			name: "release metadata body", src: GitHubRelease{Repo: "o/r", Asset: "Country.mmdb"},
			response:    &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(iotest.ErrReader(errors.New(transportURL)))},
			wantMessage: "read HTTP response",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := NewStore(t.TempDir())
			store.Client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
				return tt.response, tt.transport
			})
			changed, err := store.Update(t.Context(), "db", tt.src, UpdateOptions{})
			require.False(t, changed)
			require.ErrorContains(t, err, tt.wantMessage)
			if tt.wantCause != nil {
				assert.ErrorIs(t, err, tt.wantCause)
			}
			st := store.State("db")
			assert.Equal(t, 1, st.Failures)
			assert.Equal(t, err.Error(), st.Error)
			for _, detail := range []string{"fixture-path-value", "fixture-query-value", "fixture-transport-value"} {
				assert.NotContains(t, err.Error(), detail, "diagnostics include private URL component %q", detail)
				assert.NotContains(t, st.Error, detail, "diagnostics include private URL component %q", detail)
			}
		})
	}
}

func TestGeoStateOmitsLegacyErrorURL(t *testing.T) {
	const artifact = "https://geo.example/db?fixture-value"
	src := URLSource{URL: artifact}
	store := NewStore(t.TempDir())
	now := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	store.Now = func() time.Time { return now }
	raw := fmt.Appendf(nil, `{"source":%q,"url":%q,"error":%q,"checked":%q,"failures":1}`,
		src.Key(), artifact, artifact+": HTTP 404", now.Format(time.RFC3339))
	require.NoError(t, os.WriteFile(filepath.Join(store.Dir, "db.json"), raw, 0o600))
	st := store.State("db")
	assert.NotEmpty(t, st.Error, "legacy diagnostic not replaced")
	assert.NotContains(t, st.Error, "fixture-value", "legacy diagnostic not replaced")
	assert.Equal(t, artifact, st.URL, "legacy cache identity or retry backoff changed")
	assert.Equal(t, 1, st.Failures, "legacy cache identity or retry backoff changed")
	assert.False(t, store.Due("db", src), "legacy cache identity or retry backoff changed")
}

func TestUnpacksTarGz(t *testing.T) {
	raw, _ := os.ReadFile(testDB(t))
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	tw.WriteHeader(&tar.Header{Name: "GeoLite2-Country_20261105/README.txt", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg})
	tw.Write([]byte("hi"))
	tw.WriteHeader(&tar.Header{Name: "GeoLite2-Country_20261105/GeoLite2-Country.mmdb", Mode: 0o644, Size: int64(len(raw)), Typeflag: tar.TypeReg})
	tw.Write(raw)
	tw.Close()
	srv := newServer(t)
	srv.files["/db.tar.gz"] = gzipped(b.Bytes())
	store := newStore(t, srv, time.Now())
	_, err := store.Update(context.Background(), "tar", URLSource{URL: srv.URL + "/db.tar.gz"}, UpdateOptions{})
	require.NoError(t, err)
	db := openDB(t, store.Path("tar"))
	db.Close()
}

func TestRejectsGarbageAndPlainHTTP(t *testing.T) {
	srv := newServer(t)
	srv.files["/x.mmdb"] = []byte("<html>error</html>")
	srv.files["/asn.mmdb"], _ = os.ReadFile(writeDB(t, map[string]string{}))
	store := newStore(t, srv, time.Now())
	for _, u := range []string{srv.URL + "/x.mmdb", srv.URL + "/asn.mmdb", "http://example.com/country.mmdb"} {
		_, err := store.Update(context.Background(), "bad", URLSource{URL: u}, UpdateOptions{})
		assert.Error(t, err, "%s: want error", u)
	}
	_, err := os.Stat(store.Path("bad"))
	assert.Error(t, err, "database file must not be created")
	// Each URL is a new source, so the failure count restarts.
	st := store.State("bad")
	assert.Equal(t, 1, st.Failures)
	assert.Contains(t, st.Error, "HTTPS")
}

func TestDueAndBackoff(t *testing.T) {
	assert.Equal(t, 10*time.Minute, Backoff(1))
	assert.Equal(t, 20*time.Minute, Backoff(2))
	assert.Equal(t, 6*time.Hour, Backoff(20))
	srv := newServer(t)
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	store := newStore(t, srv, now)
	src := URLSource{URL: srv.URL + "/missing.mmdb"}
	assert.True(t, store.Due("m", src), "a new database is checked immediately")
	store.Update(context.Background(), "m", src, UpdateOptions{})
	assert.False(t, store.Due("m", src), "after a failure, wait for backoff")
	store.Now = func() time.Time { return now.Add(11 * time.Minute) }
	assert.True(t, store.Due("m", src), "retry after backoff")
	assert.True(t, store.Due("m", URLSource{URL: srv.URL + "/other.mmdb"}), "a changed source is checked immediately")
}

func TestPruneRemovesOnlyManagedFiles(t *testing.T) {
	raw, _ := os.ReadFile(testDB(t))
	srv := newServer(t)
	srv.files["/a.mmdb"] = raw
	store := newStore(t, srv, time.Now())
	for _, id := range []string{"keep", "gone"} {
		_, err := store.Update(context.Background(), id, URLSource{URL: srv.URL + "/a.mmdb"}, UpdateOptions{})
		require.NoError(t, err)
	}
	foreign := filepath.Join(store.Dir, "user.mmdb")
	os.WriteFile(foreign, raw, 0o644)
	store.Prune(map[string]bool{"keep": true})
	for path, want := range map[string]bool{store.Path("keep"): true, store.Path("gone"): false, foreign: true} {
		_, err := os.Stat(path)
		assert.Equal(t, want, err == nil, "%s: exists", path)
	}
}

func TestBuiltinsAreHTTPS(t *testing.T) {
	seen := map[string]bool{}
	for _, b := range Builtins {
		assert.NotEmpty(t, b.ID, "builtin %+v", b)
		assert.False(t, seen[b.ID], "builtin %+v", b)
		assert.NotNil(t, b.Source, "builtin %+v", b)
		assert.NotEmpty(t, b.License, "builtin %+v", b)
		seen[b.ID] = true
		if u, ok := b.Source.(URLSource); ok {
			assert.True(t, strings.HasPrefix(u.URL, "https://"), "%s: %s", b.ID, u.URL)
		}
	}
}

func TestFlag(t *testing.T) {
	assert.Equal(t, "🇷🇺", Flag("ru"))
	assert.Equal(t, "", Flag(""))
}

// Skipped tar entries count against the decompression limit too.
func TestUnpackBoundsSkippedEntries(t *testing.T) {
	defer SetMaxDatabase(1 << 20)()
	raw, _ := os.ReadFile(testDB(t))
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	filler := make([]byte, 2<<20)
	tw.WriteHeader(&tar.Header{Name: "filler.bin", Mode: 0o644, Size: int64(len(filler)), Typeflag: tar.TypeReg})
	tw.Write(filler)
	tw.WriteHeader(&tar.Header{Name: "db.mmdb", Mode: 0o644, Size: int64(len(raw)), Typeflag: tar.TypeReg})
	tw.Write(raw)
	tw.Close()
	srv := newServer(t)
	srv.files["/db.tar.gz"] = gzipped(b.Bytes())
	store := newStore(t, srv, time.Now())
	_, err := store.Update(context.Background(), "big", URLSource{URL: srv.URL + "/db.tar.gz"}, UpdateOptions{})
	require.ErrorContains(t, err, "size limit")
}

// State may contain tokens from custom URLs, so only the owner can read it.
func TestStateIsOwnerOnly(t *testing.T) {
	raw, _ := os.ReadFile(testDB(t))
	srv := newServer(t)
	srv.files["/a.mmdb"] = raw
	store := newStore(t, srv, time.Now())
	os.MkdirAll(store.Dir, 0o755)
	os.WriteFile(filepath.Join(store.Dir, "a.json.tmp"), nil, 0o644) // left by an interrupted write
	_, err := store.Update(context.Background(), "a", URLSource{URL: srv.URL + "/a.mmdb?token=secret"}, UpdateOptions{})
	require.NoError(t, err)
	fi, err := os.Stat(filepath.Join(store.Dir, "a.json"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
}

func TestUpdatePublicationGuardKeepsLastGood(t *testing.T) {
	srv := newServer(t)
	srv.files["/old.mmdb"], _ = os.ReadFile(testDB(t))
	srv.files["/new.mmdb"], _ = os.ReadFile(writeDB(t, map[string]string{"8.0.0.0/8": "DE"}))
	store := newStore(t, srv, time.Now())
	old := URLSource{URL: srv.URL + "/old.mmdb"}
	_, err := store.Update(t.Context(), "db", old, UpdateOptions{})
	require.NoError(t, err)
	before := store.State("db")
	next := URLSource{URL: srv.URL + "/new.mmdb"}
	for _, cancelDuringCommit := range []bool{false, true} {
		stale := errors.New("configuration changed")
		ctx, cancel := context.WithCancelCause(t.Context())
		opt := UpdateOptions{Publish: func(commit func() error) error {
			if cancelDuringCommit {
				cancel(stale)
				return commit()
			}
			return stale
		}}
		changed, err := store.Update(ctx, "db", next, opt)
		cancel(nil)
		require.False(t, changed)
		require.ErrorIs(t, err, stale)
		got, err := os.ReadFile(store.Path("db"))
		require.NoError(t, err)
		require.Equal(t, srv.files["/old.mmdb"], got, "superseded attempt changed the last good database")
		require.Equal(t, before, store.State("db"), "superseded attempt changed state")
		_, err = os.Stat(store.Path("db") + ".tmp")
		require.ErrorIs(t, err, os.ErrNotExist, "staging file was not removed")
	}
	require.Equal(t, 2, srv.hits["/new.mmdb"], "stale candidates were not downloaded before publication")
}

func zipOf(t *testing.T, entries map[string][]byte) []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, name := range []string{"LICENSE-CC-BY-SA-4.0.TXT", "README_LITE.TXT", "IP2LOCATION-LITE-DB1.MMDB"} {
		data, ok := entries[name]
		if !ok {
			continue
		}
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = w.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return b.Bytes()
}

// IP2Location LITE publishes its MMDB files inside ZIP archives.
func TestUnpacksZip(t *testing.T) {
	raw, _ := os.ReadFile(testDB(t))
	srv := newServer(t)
	srv.files["/db.mmdb.zip"] = zipOf(t, map[string][]byte{
		"LICENSE-CC-BY-SA-4.0.TXT":  []byte("license"),
		"README_LITE.TXT":           []byte("readme"),
		"IP2LOCATION-LITE-DB1.MMDB": raw,
	})
	store := newStore(t, srv, time.Now())
	_, err := store.Update(context.Background(), "zip", URLSource{URL: srv.URL + "/db.mmdb.zip"}, UpdateOptions{})
	require.NoError(t, err)
	got, err := os.ReadFile(store.Path("zip"))
	require.NoError(t, err)
	assert.Equal(t, raw, got, "installed file is the .mmdb entry")
}

func TestZipWithoutMMDBIsRejected(t *testing.T) {
	srv := newServer(t)
	srv.files["/nommdb.zip"] = zipOf(t, map[string][]byte{"README_LITE.TXT": []byte("readme")})
	store := newStore(t, srv, time.Now())
	_, err := store.Update(context.Background(), "nommdb", URLSource{URL: srv.URL + "/nommdb.zip"}, UpdateOptions{})
	assert.ErrorContains(t, err, "no .mmdb file")
	_, err = os.Stat(store.Path("nommdb"))
	assert.Error(t, err, "database file must not be created")
}

func TestZipEntryIsBounded(t *testing.T) {
	defer SetMaxDatabase(1 << 20)()
	srv := newServer(t)
	srv.files["/big.zip"] = zipOf(t, map[string][]byte{"IP2LOCATION-LITE-DB1.MMDB": make([]byte, 2<<20)})
	store := newStore(t, srv, time.Now())
	_, err := store.Update(context.Background(), "bigzip", URLSource{URL: srv.URL + "/big.zip"}, UpdateOptions{})
	require.ErrorContains(t, err, "size limit")
}

func TestIP2LocationLiteBuiltin(t *testing.T) {
	b, ok := FindBuiltin("ip2location-lite")
	require.True(t, ok)
	assert.Equal(t, KindCountry, b.Kind)
	assert.False(t, b.Enabled, "new built-ins stay off until a user enables them")
	assert.Equal(t, "CC BY-SA 4.0", b.License)
	assert.Equal(t, "KeenProxy uses the IP2Location LITE database for IP geolocation", b.Attribution)
	src, ok := b.Source.(URLSource)
	require.True(t, ok)
	assert.Equal(t, "https://download.ip2location.com/lite/ip2location/db1/IP2LOCATION-LITE-DB1.MMDB.ZIP", src.URL)
}
