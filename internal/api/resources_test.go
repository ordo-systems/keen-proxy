package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/resourceexchange"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	resourcePreviewPath = "/api/resources/preview"
	resourceExportPath  = "/api/resources/export"
)

func resourceRequest(path, contentType string, body io.Reader, token string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, body)
	r.RemoteAddr = lan
	r.Header.Set("Content-Type", contentType)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return r
}

func resourceResponse[T any](t *testing.T, h http.Handler, r *http.Request, status int) T {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return decodeResourceResponse[T](t, w, status)
}

func decodeResourceResponse[T any](t *testing.T, w *httptest.ResponseRecorder, status int) T {
	t.Helper()
	require.Equal(t, status, w.Code, "response: %d %v %s", w.Code, w.Header(), w.Body)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"), "response: %d %v %s", w.Code, w.Header(), w.Body)
	require.Equal(t, "application/json; charset=utf-8", w.Header().Get("Content-Type"), "response: %d %v %s", w.Code, w.Header(), w.Body)
	var result T
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	return result
}

func resourceError(t *testing.T, h http.Handler, r *http.Request, status int) {
	t.Helper()
	got := resourceResponse[map[string]string](t, h, r, status)
	require.NotEmpty(t, got["error"], "missing JSON error: %+v", got)
}

type resourceUnreadBody struct{ read bool }

func (b *resourceUnreadBody) Read([]byte) (int, error) {
	b.read = true
	return 0, io.EOF
}

func TestResourceExchangeAuth(t *testing.T) {
	s, _ := newServer()
	h := s.Handler()
	for _, tc := range []struct{ path, media string }{
		{resourcePreviewPath, "application/octet-stream"},
		{resourceExportPath, "application/json"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			body := &resourceUnreadBody{}
			resourceError(t, h, resourceRequest(tc.path+"?format=txt", tc.media, body, ""), http.StatusUnauthorized)
			require.False(t, body.read, "unauthorized body was read")
		})
	}
	r := resourceRequest(routerOrigin+resourcePreviewPath+"?format=txt", "application/octet-stream", strings.NewReader("example.org"), "")
	r.AddCookie(loginPanelSession(t, h, routerOrigin))
	got := resourceResponse[resourceexchange.Preview](t, h, r, http.StatusOK)
	require.True(t, got.Valid, "cookie-authenticated preview invalid: %+v", got)
}

func TestResourceExchangeTransport(t *testing.T) {
	s, _ := newServer()
	h := s.Handler()
	for _, tc := range []struct {
		name, path, media, body string
		status                  int
	}{
		{"missing format", resourcePreviewPath, "application/octet-stream", "", http.StatusBadRequest},
		{"unknown format", resourceExportPath + "?format=xml", "application/json", "", http.StatusBadRequest},
		{"repeated format", resourcePreviewPath + "?format=txt&format=txt", "application/octet-stream", "", http.StatusBadRequest},
		{"extra parameter", resourceExportPath + "?format=txt&source=file", "application/json", "", http.StatusBadRequest},
		{"malformed query", resourcePreviewPath + "?format=txt&%xx", "application/octet-stream", "", http.StatusBadRequest},
		{"wrong preview media", resourcePreviewPath + "?format=txt", "text/plain", "", http.StatusUnsupportedMediaType},
		{"wrong export media", resourceExportPath + "?format=txt", "application/octet-stream", "", http.StatusUnsupportedMediaType},
		{"trailing object", resourceExportPath + "?format=txt", "application/json", `{"entries":[]} {}`, http.StatusBadRequest},
		{"trailing garbage", resourceExportPath + "?format=txt", "application/json", `{"entries":[]} junk`, http.StatusBadRequest},
		{"unknown field", resourceExportPath + "?format=txt", "application/json", `{"entries":[],"target":"direct"}`, http.StatusBadRequest},
		{"duplicate field", resourceExportPath + "?format=txt", "application/json", `{"entries":[],"entries":[]}`, http.StatusBadRequest},
		{"missing entries", resourceExportPath + "?format=txt", "application/json", `{"name":"example"}`, http.StatusBadRequest},
		{"null entries", resourceExportPath + "?format=txt", "application/json", `{"entries":null}`, http.StatusBadRequest},
		{"non-array entries", resourceExportPath + "?format=txt", "application/json", `{"entries":{}}`, http.StatusBadRequest},
		{"duplicate entry type", resourceExportPath + "?format=txt", "application/json", `{"entries":[{"type":"ip_cidr","type":"domain_suffix","value":"example.org"}]}`, http.StatusBadRequest},
		{"duplicate entry value", resourceExportPath + "?format=txt", "application/json", `{"entries":[{"type":"domain_suffix","value":"example.org","value":"another.example"}]}`, http.StatusBadRequest},
		{"duplicate entry activation", resourceExportPath + "?format=txt", "application/json", `{"entries":[{"type":"domain_suffix","value":"example.org","disabled":true,"disabled":false}]}`, http.StatusBadRequest},
		{"null entry activation", resourceExportPath + "?format=txt", "application/json", `{"entries":[{"type":"domain_suffix","value":"example.org","disabled":null}]}`, http.StatusBadRequest},
		{"string entry activation", resourceExportPath + "?format=txt", "application/json", `{"entries":[{"type":"domain_suffix","value":"example.org","disabled":"false"}]}`, http.StatusBadRequest},
		{"missing entry type", resourceExportPath + "?format=txt", "application/json", `{"entries":[{"value":"example.org"}]}`, http.StatusBadRequest},
		{"wrong entry field case", resourceExportPath + "?format=txt", "application/json", `{"entries":[{"Type":"domain_suffix","value":"example.org"}]}`, http.StatusBadRequest},
		{"unknown entry field", resourceExportPath + "?format=txt", "application/json", `{"entries":[{"type":"ip_cidr","value":"192.0.2.1","target":"direct"}]}`, http.StatusBadRequest},
		{"null list", resourceExportPath + "?format=txt", "application/json", `null`, http.StatusBadRequest},
		{"type mismatch", resourceExportPath + "?format=txt", "application/json", `{"entries":[{"type":"ip_cidr","value":"example.org"}]}`, http.StatusUnprocessableEntity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resourceError(t, h, resourceRequest(tc.path, tc.media, strings.NewReader(tc.body), s.Token), tc.status)
		})
	}

	req := resourceRequest(resourceExportPath+"?format=json", "application/json", strings.NewReader(`{"entries":[]}`), s.Token)
	got := resourceResponse[struct {
		Data []byte `json:"data"`
	}](t, h, req, http.StatusOK)
	preview := resourceexchange.Decode(resourceexchange.JSON, got.Data)
	require.True(t, preview.Valid, "empty list export: %+v", preview)
	require.Empty(t, preview.List.Entries, "empty list export: %+v", preview)
}

func TestResourceExchangeBodyLimit(t *testing.T) {
	s, _ := newServer()
	h := s.Handler()
	path := resourcePreviewPath + "?format=txt"
	const octets = "application/octet-stream"
	t.Run("declared oversized body is not read", func(t *testing.T) {
		body := &resourceUnreadBody{}
		req := resourceRequest(path, octets, body, s.Token)
		req.ContentLength = resourceexchange.MaxFileBytes + 1
		resourceError(t, h, req, http.StatusRequestEntityTooLarge)
		require.False(t, body.read, "declared oversized body was read")
	})

	exact := "#" + strings.Repeat(" ", resourceexchange.MaxFileBytes-1)
	got := resourceResponse[resourceexchange.Preview](t, h, resourceRequest(path, octets, strings.NewReader(exact), s.Token), http.StatusOK)
	require.True(t, got.Valid, "preview at size limit failed: %+v", got)

	// An unknown Content-Length exercises the actual MaxBytesReader limits.
	preview := io.MultiReader(strings.NewReader(exact), strings.NewReader(" "))
	resourceError(t, h, resourceRequest(path, octets, preview, s.Token), http.StatusRequestEntityTooLarge)
	// An otherwise valid JSON object is still oversized if trailing whitespace
	// takes it beyond the limit. Check that validation reads through EOF.
	export := io.MultiReader(strings.NewReader(`{"entries":[]}`), strings.NewReader(strings.Repeat(" ", maxResourceExportBytes)))
	exportPath := resourceExportPath + "?format=txt"
	resourceError(t, h, resourceRequest(exportPath, "application/json", export, s.Token), http.StatusRequestEntityTooLarge)

	const entry = `{"type":"ip_cidr","value":"192.0.2.1"}`
	entries := io.MultiReader(strings.NewReader(`{"entries":[`), strings.NewReader(strings.Repeat(entry+",", resourceexchange.MaxEntries)), strings.NewReader(entry+`]}`))
	resourceError(t, h, resourceRequest(exportPath, "application/json", entries, s.Token), http.StatusUnprocessableEntity)
}

func TestResourceExchangePreviewAndExportDoNotApply(t *testing.T) {
	s, d := newServer()
	d.cfg.Groups = []model.Group{{Name: "Saved group", Target: "direct", Entries: []string{"saved.example"}}}
	d.cfg.LocalPresets = []model.LocalPreset{{ID: "saved", Name: "Saved preset", Entries: []string{"saved.example"}}}
	h := s.Handler()
	before := do(t, h, http.MethodGet, "/api/config", "", s.Token, lan)
	require.Equal(t, http.StatusOK, before.Code, "initial configuration: %s", before.Body)

	previewPath := resourcePreviewPath + "?format=txt"
	valid := resourceResponse[resourceexchange.Preview](t, h, resourceRequest(previewPath, "application/octet-stream", strings.NewReader("*.Example.ORG.\n192.0.2.12\nexample.org\n"), s.Token), http.StatusOK)
	wantEntries := []resourceexchange.Entry{{Type: resourceexchange.DomainSuffix, Value: "example.org"}, {Type: resourceexchange.IPCIDR, Value: "192.0.2.12/32"}}
	require.True(t, valid.Valid, "valid preview: %+v", valid)
	require.Empty(t, valid.Issues, "valid preview: %+v", valid)
	require.Equal(t, 1, valid.Duplicates, "valid preview: %+v", valid)
	require.Equal(t, wantEntries, valid.List.Entries, "valid preview: %+v", valid)
	invalid := resourceResponse[resourceexchange.Preview](t, h, resourceRequest(previewPath, "application/octet-stream", strings.NewReader("example.org\ninvalid..example\n"), s.Token), http.StatusOK)
	require.False(t, invalid.Valid, "invalid preview: %+v", invalid)
	require.Len(t, invalid.Issues, 1, "invalid preview: %+v", invalid)
	require.Equal(t, "line 2", invalid.Issues[0].Location, "invalid preview: %+v", invalid)

	body := `{"name":"Example","entries":[{"type":"domain_suffix","value":"EXAMPLE.ORG"},{"type":"ip_cidr","value":"192.0.2.12"},{"type":"domain_suffix","value":"omitted.example","disabled":true}]}`
	got := resourceResponse[struct {
		Data   string   `json:"data"`
		Losses []string `json:"losses"`
	}](t, h, resourceRequest(resourceExportPath+"?format=txt", "application/json; charset=utf-8", strings.NewReader(body), s.Token), http.StatusOK)
	wantLosses := []string{"The list name is not represented in this format.", "Disabled entries are omitted in this format."}
	require.Equal(t, base64.StdEncoding.EncodeToString([]byte("example.org\n192.0.2.12/32\n")), got.Data, "unexpected export: %+v", got)
	require.Equal(t, wantLosses, got.Losses, "unexpected export: %+v", got)

	after := do(t, h, http.MethodGet, "/api/config", "", s.Token, lan)
	require.Nil(t, d.applied, "exchange changed configuration")
	require.Equal(t, http.StatusOK, after.Code, "configuration status")
	require.Equal(t, before.Body.Bytes(), after.Body.Bytes(), "exchange changed configuration")
}

func TestResourceExchangeDemoSRSRoundTrip(t *testing.T) {
	s, fake := newServer()
	s.D = demo.New(fake.cfg)
	h := s.Handler()
	input := `{"version":2,"rules":[{"domain_suffix":["example.org"],"ip_cidr":["192.0.2.0/25","192.0.2.128/25","2001:db8::/32"]}]}`
	source := resourceResponse[resourceexchange.Preview](t, h, resourceRequest(resourcePreviewPath+"?format=sing-box-json", "application/octet-stream", strings.NewReader(input), s.Token), http.StatusOK)
	require.True(t, source.Valid, "source preview: %+v", source)
	require.Len(t, source.List.Entries, 4, "source preview: %+v", source)
	list, err := json.Marshal(source.List)
	require.NoError(t, err)
	exported := resourceResponse[struct {
		Data   []byte   `json:"data"`
		Losses []string `json:"losses"`
	}](t, h, resourceRequest(resourceExportPath+"?format=srs", "application/json", bytes.NewReader(list), s.Token), http.StatusOK)
	require.True(t, bytes.HasPrefix(exported.Data, []byte("SRS")), "expected SRS bytes, got %d bytes", len(exported.Data))
	require.NotNil(t, exported.Losses, "expected empty losses array, got %#v", exported.Losses)
	require.Empty(t, exported.Losses, "expected empty losses array, got %#v", exported.Losses)
	recovered := resourceResponse[resourceexchange.Preview](t, h, resourceRequest(resourcePreviewPath+"?format=srs", "application/octet-stream", bytes.NewReader(exported.Data), s.Token), http.StatusOK)
	entrySet := func(entries []resourceexchange.Entry) map[resourceexchange.Entry]int {
		set := make(map[resourceexchange.Entry]int, len(entries))
		for _, entry := range entries {
			set[entry]++
		}
		return set
	}
	require.True(t, recovered.Valid, "SRS did not preserve suffix and CIDR entries: %+v", recovered)
	require.Equal(t, entrySet(source.List.Entries), entrySet(recovered.List.Entries), "SRS did not preserve suffix and CIDR entries: %+v", recovered)
}

type resourcePausedReader struct {
	io.Reader
	started chan struct{}
	resume  <-chan struct{}
}

func (p *resourcePausedReader) Read(dst []byte) (int, error) {
	if p.started != nil {
		close(p.started)
		p.started = nil
		<-p.resume
	}
	return p.Reader.Read(dst)
}

func startResourceRequest(h http.Handler, r *http.Request) <-chan *httptest.ResponseRecorder {
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		done <- w
	}()
	return done
}

func TestResourceExchangeSerializesBeforeReading(t *testing.T) {
	s, _ := newServer()
	h := s.Handler()
	requests := [...]struct{ path, media, body string }{
		{resourcePreviewPath + "?format=txt", "application/octet-stream", "example.org"},
		{resourceExportPath + "?format=txt", "application/json", `{"entries":[]}`},
	}
	for i, active := range requests {
		t.Run(active.path, func(t *testing.T) {
			started, resume := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(resume) })
			t.Cleanup(unblock)
			body := &resourcePausedReader{Reader: strings.NewReader(active.body), started: started, resume: resume}
			first := resourceRequest(active.path, active.media, body, s.Token)
			done := startResourceRequest(h, first)
			select {
			case <-started:
			case w := <-done:
				require.Failf(t, "active exchange returned before reading", "%d %s", w.Code, w.Body)
			case <-time.After(5 * time.Second):
				require.Fail(t, "active exchange did not begin reading")
			}

			other := requests[1-i]
			unread := &resourceUnreadBody{}
			competing := startResourceRequest(h, resourceRequest(other.path, other.media, unread, s.Token))
			select {
			case w := <-competing:
				got := decodeResourceResponse[map[string]string](t, w, http.StatusServiceUnavailable)
				require.False(t, unread.read, "busy exchange did not reject the competing body: response=%v %s", w.Header(), w.Body)
				require.NotEmpty(t, got["error"], "busy exchange did not reject the competing body: response=%v %s", w.Header(), w.Body)
				require.Equal(t, "close", w.Header().Get("Connection"), "busy exchange did not reject the competing body: response=%v %s", w.Header(), w.Body)
			case <-time.After(5 * time.Second):
				require.Fail(t, "competing exchange waited for the gate instead of being rejected")
			}
			unblock()
			select {
			case w := <-done:
				decodeResourceResponse[json.RawMessage](t, w, http.StatusOK)
			case <-time.After(5 * time.Second):
				require.Fail(t, "active exchange did not finish")
			}
			resourceResponse[json.RawMessage](t, h, resourceRequest(other.path, other.media, strings.NewReader(other.body), s.Token), http.StatusOK)
		})
	}
}

func TestReadResourceEntryRegression(t *testing.T) {
	const entry = `{"type":"domain_suffix","value":"first.example"}`
	first := resourceexchange.Entry{Type: "domain_suffix", Value: "first.example"}
	for _, tt := range []struct {
		name, input string
		want        resourceexchange.Entry
		err         error
	}{
		{"absent disabled", entry, first, nil},
		{"fields out of order", `{"disabled":true,"value":"192.0.2.1","type":"ip_cidr"}`, resourceexchange.Entry{Type: "ip_cidr", Value: "192.0.2.1", Disabled: true}, nil},
		{"present zero values", `{"value":"","type":"","disabled":false}`, resourceexchange.Entry{}, nil},
		{"no token", "", resourceexchange.Entry{}, io.EOF},
		{"not an object", `[]`, resourceexchange.Entry{}, errInvalidResourceList},
		{"missing type", `{"value":"first.example"}`, resourceexchange.Entry{Value: "first.example"}, errInvalidResourceList},
		{"missing value", `{"type":"domain_suffix"}`, resourceexchange.Entry{Type: "domain_suffix"}, errInvalidResourceList},
		{"wrong case", `{"Type":"domain_suffix","value":"first.example"}`, resourceexchange.Entry{}, errInvalidResourceList},
		{"unknown key", `{"extra":?}`, resourceexchange.Entry{}, errInvalidResourceList},
		{"duplicate type", `{"type":"domain_suffix","type":?}`, resourceexchange.Entry{Type: "domain_suffix"}, errInvalidResourceList},
		{"duplicate empty value", `{"value":"","value":"first.example","type":"domain_suffix"}`, resourceexchange.Entry{}, errInvalidResourceList},
		{"duplicate false disabled", `{"disabled":false,"type":"domain_suffix","value":"first.example","disabled":true}`, first, errInvalidResourceList},
		{"null type", `{"type":null,"value":"first.example"}`, resourceexchange.Entry{}, errInvalidResourceList},
		{"numeric value", `{"type":"domain_suffix","value":12}`, resourceexchange.Entry{Type: "domain_suffix"}, errInvalidResourceList},
		{"string disabled", `{"type":"domain_suffix","value":"first.example","disabled":"false"}`, first, errInvalidResourceList},
	} {
		t.Run(tt.name, func(t *testing.T) {
			input := tt.input
			if tt.err == nil {
				input += ` true`
			}
			dec := json.NewDecoder(strings.NewReader(input))
			got, err := readResourceEntry(dec)
			require.Equal(t, tt.want, got)
			if tt.err == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.err)
			}
			if tt.err == nil {
				next, err := dec.Token()
				require.NoError(t, err)
				require.Equal(t, true, next)
			}
		})
	}

	for _, tt := range []struct {
		input string
		want  resourceexchange.Entry
	}{
		{`{"type":"domain_suffix"`, resourceexchange.Entry{Type: "domain_suffix"}},
		{strings.TrimSuffix(entry, "}"), first},
		{`{"type":"domain_suffix" "value":"first.example"}`, resourceexchange.Entry{Type: "domain_suffix"}},
		{`{"type":"domain_suffix","value":?}`, resourceexchange.Entry{Type: "domain_suffix"}},
	} {
		dec := json.NewDecoder(strings.NewReader(tt.input))
		got, err := readResourceEntry(dec)
		var syntax *json.SyntaxError
		assert.Equal(t, tt.want, got, "%s", tt.input)
		assert.ErrorAs(t, err, &syntax, "%s", tt.input)
	}
}

func TestReadResourceListRegression(t *testing.T) {
	const empty = `{"entries":[]}`
	const firstJSON = `{"type":"domain_suffix","value":"first.example"}`
	const secondJSON = `{"disabled":true,"value":"192.0.2.1","type":"ip_cidr"}`
	first := resourceexchange.Entry{Type: "domain_suffix", Value: "first.example"}
	ordered := []resourceexchange.Entry{first, {Type: "ip_cidr", Value: "192.0.2.1", Disabled: true}, first}
	for _, tt := range []struct {
		name, input string
		want        resourceexchange.List
		err         error
	}{
		{"name after entries", `{"entries":[` + firstJSON + `,` + secondJSON + `,` + firstJSON + `],"name":"Sample"}` + "\t\r\n ", resourceexchange.List{Name: "Sample", Entries: ordered}, nil},
		{"name before entries", `{"name":"Sample","entries":[]}`, resourceexchange.List{Name: "Sample"}, nil},
		{"optional name", empty, resourceexchange.List{}, nil},
		{"no token", "", resourceexchange.List{}, io.EOF},
		{"root not an object", `null`, resourceexchange.List{}, errInvalidResourceList},
		{"missing entries", `{"name":"Sample"}`, resourceexchange.List{Name: "Sample"}, errInvalidResourceList},
		{"wrong case", `{"Entries":[]}`, resourceexchange.List{}, errInvalidResourceList},
		{"unknown field before value", `{"entries":[],"target":?}`, resourceexchange.List{}, errInvalidResourceList},
		{"duplicate empty name", `{"name":"","name":"Sample","entries":[]}`, resourceexchange.List{}, errInvalidResourceList},
		{"duplicate empty entries", `{"entries":[],"entries":?}`, resourceexchange.List{}, errInvalidResourceList},
		{"null name", `{"entries":[` + firstJSON + `],"name":null}`, resourceexchange.List{Entries: []resourceexchange.Entry{first}}, errInvalidResourceList},
		{"null entries", `{"name":"Sample","entries":null}`, resourceexchange.List{Name: "Sample"}, errInvalidResourceList},
		{"partial list on bad entry", `{"entries":[` + firstJSON + `,{}],"name":"Sample"}`, resourceexchange.List{Entries: []resourceexchange.Entry{first}}, errInvalidResourceList},
		{"second JSON value", `{"name":"Sample","entries":[]} true`, resourceexchange.List{Name: "Sample"}, errInvalidResourceList},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readResourceList(strings.NewReader(tt.input))
			require.Equal(t, tt.want, got)
			if tt.err == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.err)
			}
		})
	}

	t.Run("syntax errors keep their kind", func(t *testing.T) {
		for _, input := range []string{
			`{"entries":[]`,
			`{"entries":[] "name":"Sample"}`,
			empty + ` ?`,
		} {
			_, err := readResourceList(strings.NewReader(input))
			var syntax *json.SyntaxError
			assert.ErrorAs(t, err, &syntax, "%s", input)
		}
	})
	t.Run("does not drain invalid input", func(t *testing.T) {
		// If invalid-field handling spills into the next read, this underlying
		// error replaces the diagnostic without requiring another JSON value.
		unread := errors.New("unread input")
		bad := io.MultiReader(strings.NewReader(`{"entries":[],"name":"","name":`), iotest.ErrReader(unread))
		_, err := readResourceList(bad)
		require.ErrorIs(t, err, errInvalidResourceList, "want invalid list before reading the value")
		valid := io.MultiReader(strings.NewReader(empty+" "), iotest.ErrReader(unread))
		_, err = readResourceList(valid)
		require.ErrorIs(t, err, unread)
	})
	t.Run("trailing whitespace counts toward the byte limit", func(t *testing.T) {
		const payload = empty + "  \n"
		for _, limit := range []int{len(payload), len(payload) - 1} {
			r := http.MaxBytesReader(httptest.NewRecorder(), io.NopCloser(strings.NewReader(payload)), int64(limit))
			_, err := readResourceList(r)
			closeErr := r.Close()
			assert.NoError(t, closeErr, "limit %d", limit)
			if limit == len(payload) {
				assert.NoError(t, err, "limit %d", limit)
			} else {
				var tooLarge *http.MaxBytesError
				if assert.ErrorAs(t, err, &tooLarge, "limit %d", limit) {
					assert.Equal(t, int64(limit), tooLarge.Limit, "limit %d", limit)
				}
			}
		}
	})
	t.Run("entry cap precedes validation of the next entry", func(t *testing.T) {
		const max = 20_000
		prefix := `{"entries":[` + strings.Repeat(firstJSON+",", max-1) + firstJSON
		got, err := readResourceList(strings.NewReader(prefix + `]}`))
		require.NoError(t, err, "exact cap")
		require.Len(t, got.Entries, max, "exact cap")
		require.Equal(t, first, got.Entries[0], "exact cap")
		require.Equal(t, first, got.Entries[max-1], "exact cap")
		got, err = readResourceList(strings.NewReader(prefix + `,{}],"target":?}`))
		require.ErrorIs(t, err, errResourceEntryLimit, "above cap: want entry limit before bad entry")
		require.Len(t, got.Entries, max, "above cap")
	})
}
