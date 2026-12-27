package ndms

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type trackingBody struct {
	reader   io.Reader
	closeErr error
	reads    int
	bytes    int
	closes   int
}

func (b *trackingBody) Read(p []byte) (int, error) {
	b.reads++
	n, err := b.reader.Read(p)
	b.bytes += n
	return n, err
}

func (b *trackingBody) Close() error {
	b.closes++
	return b.closeErr
}

type readFunc func([]byte) (int, error)

func (f readFunc) Read(p []byte) (int, error) { return f(p) }

func TestReadSnapshot(t *testing.T) {
	const emptyHosts = `{"host":[]}`
	const catalog = `{"Policy1":{"description":"Other"},"Policy0":{"description":"Selected","mark":1}}`
	for _, tc := range []struct{ name, catalog, hotspot, reason string }{
		{"empty", `{}`, emptyHosts, ""},
		{"known", catalog, `{"host":[{"mac":"02-00-00-00-00-01","policy":"Policy0"},{"mac":"02:00:00:00:00:02"}]}`, ""},
		{"missing host", catalog, `{}`, ReasonFormat},
		{"live list", catalog, `[{"mac":"02:00:00:00:00:01"}]`, ReasonFormat},
		{"null host", catalog, `{"host":null}`, ReasonFormat},
		{"duplicate host field", catalog, `{"host":[{}],"host":[]}`, ReasonFormat},
		{"missing mac", catalog, `{"host":[{"policy":"Policy0"}]}`, ReasonFormat},
		{"malformed mac", catalog, `{"host":[{"mac":"unparseable"}]}`, ReasonFormat},
		{"non-6-byte mac", catalog, `{"host":[{"mac":"02:00:00:00:00:00:00:01"}]}`, ReasonFormat},
		{"duplicate mac", catalog, `{"host":[{"mac":"02-00-00-00-00-01"},{"mac":"02:00:00:00:00:01","policy":"Policy0"}]}`, ReasonFormat},
		{"unresolved policy", catalog, `{"host":[{"mac":"02:00:00:00:00:01","policy":"Policy2"}]}`, ReasonFormat},
		{"null policy", catalog, `{"host":[{"mac":"02:00:00:00:00:01","policy":null}]}`, ReasonFormat},
		{"empty policy", catalog, `{"host":[{"mac":"02:00:00:00:00:01","policy":""}]}`, ReasonFormat},
		{"blank catalog id", `{" \t":{}}`, emptyHosts, ReasonFormat},
		{"invalid catalog row", `{"Policy0":{"description":false}}`, emptyHosts, ReasonFormat},
		{"null catalog row", `{"Policy0":null}`, emptyHosts, ReasonFormat},
		{"duplicate catalog ID", `{"Policy0":{},"Policy0":{"description":"Other"}}`, emptyHosts, ReasonFormat},
		{"RCI error", `{"status":[{"status":"error","message":"private"}]}`, emptyHosts, ReasonAPI},
		{"malformed RCI error", catalog, `{"status":[{"status":true}],"host":[]}`, ReasonFormat},
		{"oversized", catalog, strings.Repeat(" ", BodyLimit+1) + emptyHosts, ReasonFormat},
		{"trailing document", catalog, emptyHosts + `{}`, ReasonFormat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, http.MethodGet, r.Method, "unexpected request: %s %s", r.Method, r.URL)
				assert.Empty(t, r.URL.RawQuery, "unexpected request: %s %s", r.Method, r.URL)
				assert.Empty(t, r.Header.Get("Authorization"), "unexpected request: %s %s", r.Method, r.URL)
				switch r.URL.Path {
				case CatalogPath:
					_, _ = w.Write([]byte(tc.catalog))
				case HotspotPath:
					_, _ = w.Write([]byte(tc.hotspot))
				default:
					assert.Failf(t, "unexpected RCI path", "%s", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()

			snapshot, reason := ReadSnapshot(context.Background(), NewHTTPClient(), server.URL)
			require.Equal(t, tc.reason, reason)
			if tc.name == "known" {
				wantPolicies := []Policy{{ID: "Policy0", Name: "Selected"}, {ID: "Policy1", Name: "Other"}}
				require.Equal(t, wantPolicies, snapshot.Policies)
				wantHosts := map[string]string{
					"02:00:00:00:00:01": "Policy0",
					"02:00:00:00:00:02": "",
				}
				require.Equal(t, wantHosts, snapshot.Hosts)
			}
			if tc.name == "empty" {
				require.NotNil(t, snapshot.Policies, "empty snapshot = %+v", snapshot)
				require.Empty(t, snapshot.Policies, "empty snapshot = %+v", snapshot)
				require.Empty(t, snapshot.Hosts, "empty snapshot = %+v", snapshot)
			}
		})
	}
}

func TestReadSnapshotSharedDeadlineAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var deadlines []time.Time
	var reqCtxs []context.Context
	var bodies []*trackingBody
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		deadline, ok := req.Context().Deadline()
		require.True(t, ok, "request missing snapshot deadline")
		deadlines = append(deadlines, deadline)
		reqCtxs = append(reqCtxs, req.Context())
		if len(deadlines) == 1 {
			b := &trackingBody{reader: strings.NewReader(`{"a":{}}`)}
			bodies = append(bodies, b)
			return &http.Response{StatusCode: http.StatusOK, ContentLength: -1, Body: b}, nil
		}
		b := &trackingBody{reader: readFunc(func(p []byte) (int, error) {
			cancel()
			return copy(p, `{"host":[]}`), context.Canceled
		})}
		bodies = append(bodies, b)
		return &http.Response{StatusCode: http.StatusOK, ContentLength: -1, Body: b}, nil
	})}

	got, reason := ReadSnapshot(ctx, client, "http://snapshot.invalid")
	require.Equal(t, ReasonRead, reason, "got = (%+v, %q)", got, reason)
	require.Nil(t, got.Policies, "got = (%+v, %q)", got, reason)
	require.Nil(t, got.Hosts, "got = (%+v, %q)", got, reason)
	require.Len(t, deadlines, 2, "requests did not share one deadline: %v", deadlines)
	require.True(t, deadlines[0].Equal(deadlines[1]), "requests did not share one deadline: %v", deadlines)
	for i, c := range reqCtxs {
		assert.Same(t, context.Canceled, c.Err(), "request %d context err", i+1)
	}
	for i, b := range bodies {
		assert.Equal(t, 1, b.closes, "body %d closes", i+1)
	}
}

func TestNewHTTPClientNoProxyOrRedirect(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	client := NewHTTPClient()
	require.Nil(t, client.Transport.(*http.Transport).Proxy, "transport must not consult environment proxies")
	for _, tc := range []struct {
		status int
		reason string
	}{
		{http.StatusMovedPermanently, ReasonAPI},
		{http.StatusUnauthorized, ReasonAccess},
		{http.StatusForbidden, ReasonAccess},
		{http.StatusNotFound, ReasonAPI},
		{http.StatusNotImplemented, ReasonAPI},
		{http.StatusInternalServerError, ReasonRead},
	} {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, CatalogPath, r.URL.Path, "followed redirect or read after failure")
				w.Header().Set("Location", "/redirect")
				w.WriteHeader(tc.status)
			}))
			defer server.Close()
			_, reason := ReadSnapshot(context.Background(), client, server.URL)
			assert.Equal(t, tc.reason, reason, "HTTP %d", tc.status)
		})
	}
}

func TestReadObjectSizeAndEnvelopes(t *testing.T) {
	t.Run("size limits", func(t *testing.T) {
		for _, tc := range []struct {
			name            string
			length          int64
			size, wantBytes int
			reason          string
		}{
			{"advertised too large", BodyLimit + 1, 2, 0, ReasonFormat},
			{"exact limit", BodyLimit, BodyLimit, BodyLimit, ""},
			{"unknown over limit", -1, BodyLimit + 1, BodyLimit + 1, ReasonFormat},
			{"understated over limit", 2, BodyLimit + 32, BodyLimit + 1, ReasonFormat},
		} {
			t.Run(tc.name, func(t *testing.T) {
				body := &trackingBody{reader: strings.NewReader(`{}` + strings.Repeat(" ", tc.size-2)), closeErr: errors.New("ignored")}
				client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: http.StatusOK, ContentLength: tc.length, Body: body}, nil
				})}
				obj, reason := ReadObject(context.Background(), client, "http://ndms.invalid/rci/show/example")
				require.Equal(t, tc.reason, reason)
				require.Equal(t, tc.wantBytes, body.bytes)
				require.Equal(t, 1, body.closes)
				if tc.reason == "" {
					require.Equal(t, map[string]json.RawMessage{}, obj)
				}
			})
		}
	})

	t.Run("invalid UTF-8 and status envelopes", func(t *testing.T) {
		for _, tc := range []struct {
			name, body, reason string
		}{
			{"invalid utf-8", "{\"item\":\"\xff\"}", ReasonFormat},
			{"status error", `{"status":[{"status":"error","message":"detail"}]}`, ReasonAPI},
			{"status warning", `{"status":[{"status":"warning"}]}`, ReasonAPI},
			{"status message", `{"status":[{"status":"message"}]}`, ReasonAPI},
			{"status bad level", `{"status":[{"status":"ERROR"}]}`, ReasonFormat},
			{"status empty", `{"status":[]}`, ReasonFormat},
		} {
			t.Run(tc.name, func(t *testing.T) {
				body := &trackingBody{reader: strings.NewReader(tc.body)}
				client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: http.StatusOK, ContentLength: int64(len(tc.body)), Body: body}, nil
				})}
				obj, reason := ReadObject(context.Background(), client, "http://ndms.invalid/rci/show/example")
				require.Nil(t, obj)
				require.Equal(t, tc.reason, reason)
				require.Equal(t, 1, body.closes)
			})
		}
	})
}

func TestDecodeObjectAndString(t *testing.T) {
	fields, ok := DecodeObject([]byte(`{"Name":"\u0041","\u006eame":1}`))
	require.True(t, ok, "DecodeObject valid = (%v, %t)", fields, ok)
	require.Equal(t, `"\u0041"`, string(fields["Name"]))
	require.Equal(t, `1`, string(fields["name"]))

	_, ok = DecodeObject([]byte(`{"item":null,"\u0069tem":false}`))
	require.False(t, ok, "DecodeObject accepted duplicate escaped key")

	first, ok := DecodeObject([]byte(`{"a":1} {"b":2}`))
	require.False(t, ok, "DecodeObject trailing = (%v, %t)", first, ok)
	require.Equal(t, `1`, string(first["a"]))

	v, ok := DecodeString(json.RawMessage(`"hello"`))
	require.True(t, ok, "DecodeString valid = (%q, %t)", v, ok)
	require.Equal(t, "hello", v)

	for _, raw := range []string{"", "null", "123", "true", `{"a":"b"}`} {
		_, ok := DecodeString(json.RawMessage(raw))
		assert.False(t, ok, "DecodeString(%s) accepted non-string", raw)
	}
}

func TestReadDNSHosts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		status int
		want   []DNSHost
		reason string
	}{
		{
			name: "empty object",
			body: `{}`,
			want: []DNSHost{},
		},
		{
			name: "empty array",
			body: `[]`,
			want: []DNSHost{},
		},
		{
			name: "array of hosts including IPv6 raw",
			body: `[{"domain":"nas.home.arpa","address":"192.168.1.10"},{"domain":"v6.home.arpa","address":"2001:db8::1"}]`,
			want: []DNSHost{
				{Domain: "nas.home.arpa", Address: "192.168.1.10"},
				{Domain: "v6.home.arpa", Address: "2001:db8::1"},
			},
		},
		{
			name: "single object",
			body: `{"domain":"router.home.arpa","address":"192.168.1.1"}`,
			want: []DNSHost{{Domain: "router.home.arpa", Address: "192.168.1.1"}},
		},
		{
			name: "wrapped host array",
			body: `{"host":[{"domain":"printer.home.arpa","address":"192.168.1.50"}]}`,
			want: []DNSHost{{Domain: "printer.home.arpa", Address: "192.168.1.50"}},
		},
		{
			name: "wrapped empty host array",
			body: `{"host":[]}`,
			want: []DNSHost{},
		},
		{
			name:   "status error envelope",
			body:   `{"status":[{"status":"error","message":"private"}]}`,
			reason: ReasonAPI,
		},
		{
			name:   "malformed status envelope",
			body:   `{"status":[{"status":true}]}`,
			reason: ReasonFormat,
		},
		{
			name:   "missing address in array",
			body:   `[{"domain":"nas.home.arpa"}]`,
			reason: ReasonFormat,
		},
		{
			name:   "non-string domain",
			body:   `[{"domain":123,"address":"192.168.1.10"}]`,
			reason: ReasonFormat,
		},
		{
			name:   "non-string address",
			body:   `[{"domain":"nas.home.arpa","address":null}]`,
			reason: ReasonFormat,
		},
		{
			name:   "non-object in array",
			body:   `["nas.home.arpa"]`,
			reason: ReasonFormat,
		},
		{
			name:   "non-array host wrapper",
			body:   `{"host":{"domain":"nas.home.arpa","address":"192.168.1.10"}}`,
			reason: ReasonFormat,
		},
		{
			name:   "unknown object shape",
			body:   `{"other":"value"}`,
			reason: ReasonFormat,
		},
		{
			name:   "trailing token after array",
			body:   `[]{}`,
			reason: ReasonFormat,
		},
		{
			name:   "null payload",
			body:   `null`,
			reason: ReasonFormat,
		},
		{
			name:   "invalid UTF-8",
			body:   "{\"domain\":\"\xff\",\"address\":\"192.168.1.1\"}",
			reason: ReasonFormat,
		},
		{
			name:   "oversized body",
			body:   strings.Repeat(" ", BodyLimit+1) + `[]`,
			reason: ReasonFormat,
		},
		{
			name:   "unauthorized",
			status: http.StatusUnauthorized,
			body:   `{}`,
			reason: ReasonAccess,
		},
		{
			name:   "forbidden",
			status: http.StatusForbidden,
			body:   `{}`,
			reason: ReasonAccess,
		},
		{
			name:   "not implemented",
			status: http.StatusNotImplemented,
			body:   `{}`,
			reason: ReasonAPI,
		},
		{
			name:   "server error",
			status: http.StatusBadGateway,
			body:   `{}`,
			reason: ReasonRead,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, http.MethodGet, r.Method)
				assert.Equal(t, DNSHostsPath, r.URL.Path)
				assert.Empty(t, r.URL.RawQuery)
				if tc.status != 0 {
					w.WriteHeader(tc.status)
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()

			got, reason := ReadDNSHosts(context.Background(), NewHTTPClient(), server.URL)
			require.Equal(t, tc.reason, reason)
			if tc.reason == "" {
				require.NotNil(t, got)
				require.Equal(t, tc.want, got)
			} else {
				require.Nil(t, got)
			}
		})
	}
}

func TestReadDNSHostsRowBudget(t *testing.T) {
	buildArray := func(n int) string {
		var b strings.Builder
		b.WriteByte('[')
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`{"domain":"h.lan","address":"10.0.0.1"}`)
		}
		b.WriteByte(']')
		return b.String()
	}

	got, reason := parseDNSHosts([]byte(buildArray(MaxDNSHosts)))
	require.Empty(t, reason)
	require.Len(t, got, MaxDNSHosts)

	got, reason = parseDNSHosts([]byte(buildArray(MaxDNSHosts + 1)))
	require.Equal(t, ReasonFormat, reason)
	require.Nil(t, got)

	wrapped := `{"host":` + buildArray(MaxDNSHosts+1) + `}`
	got, reason = parseDNSHosts([]byte(wrapped))
	require.Equal(t, ReasonFormat, reason)
	require.Nil(t, got)
}
