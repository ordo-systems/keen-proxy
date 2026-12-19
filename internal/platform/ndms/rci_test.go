package ndms

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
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
				if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL)
				}
				switch r.URL.Path {
				case CatalogPath:
					_, _ = w.Write([]byte(tc.catalog))
				case HotspotPath:
					_, _ = w.Write([]byte(tc.hotspot))
				default:
					t.Errorf("unexpected RCI path: %s", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()

			snapshot, reason := ReadSnapshot(context.Background(), NewHTTPClient(), server.URL)
			if reason != tc.reason {
				t.Fatalf("reason = %q, want %q", reason, tc.reason)
			}
			if tc.name == "known" {
				wantPolicies := []Policy{{ID: "Policy0", Name: "Selected"}, {ID: "Policy1", Name: "Other"}}
				if !reflect.DeepEqual(snapshot.Policies, wantPolicies) {
					t.Fatalf("policies = %+v, want %+v", snapshot.Policies, wantPolicies)
				}
				wantHosts := map[string]string{
					"02:00:00:00:00:01": "Policy0",
					"02:00:00:00:00:02": "",
				}
				if !reflect.DeepEqual(snapshot.Hosts, wantHosts) {
					t.Fatalf("hosts = %+v, want %+v", snapshot.Hosts, wantHosts)
				}
			}
			if tc.name == "empty" && (snapshot.Policies == nil || len(snapshot.Policies) != 0 || len(snapshot.Hosts) != 0) {
				t.Fatalf("empty snapshot = %+v", snapshot)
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
		if !ok {
			t.Fatal("request missing snapshot deadline")
		}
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
	if reason != ReasonRead || got.Policies != nil || got.Hosts != nil {
		t.Fatalf("got = (%+v, %q), want empty snapshot with %q", got, reason, ReasonRead)
	}
	if len(deadlines) != 2 || !deadlines[0].Equal(deadlines[1]) {
		t.Fatalf("requests did not share one deadline: %v", deadlines)
	}
	for i, c := range reqCtxs {
		if c.Err() != context.Canceled {
			t.Errorf("request %d context err = %v, want canceled", i+1, c.Err())
		}
	}
	for i, b := range bodies {
		if b.closes != 1 {
			t.Errorf("body %d closes = %d, want 1", i+1, b.closes)
		}
	}
}

func TestNewHTTPClientNoProxyOrRedirect(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	client := NewHTTPClient()
	if client.Transport.(*http.Transport).Proxy != nil {
		t.Fatal("transport must not consult environment proxies")
	}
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
				if r.URL.Path != CatalogPath {
					t.Errorf("followed redirect or read after failure: %s", r.URL.Path)
				}
				w.Header().Set("Location", "/redirect")
				w.WriteHeader(tc.status)
			}))
			defer server.Close()
			_, reason := ReadSnapshot(context.Background(), client, server.URL)
			if reason != tc.reason {
				t.Errorf("HTTP %d: reason = %q, want %q", tc.status, reason, tc.reason)
			}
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
				if reason != tc.reason || body.bytes != tc.wantBytes || body.closes != 1 {
					t.Fatalf("got reason=%q bytes=%d closes=%d; want reason=%q bytes=%d closes=1", reason, body.bytes, body.closes, tc.reason, tc.wantBytes)
				}
				if tc.reason == "" && !reflect.DeepEqual(obj, map[string]json.RawMessage{}) {
					t.Fatalf("obj = %v, want empty map", obj)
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
				if obj != nil || reason != tc.reason || body.closes != 1 {
					t.Fatalf("got (%v, %q, closes=%d), want (nil, %q, closes=1)", obj, reason, body.closes, tc.reason)
				}
			})
		}
	})
}

func TestDecodeObjectAndString(t *testing.T) {
	fields, ok := DecodeObject([]byte(`{"Name":"\u0041","\u006eame":1}`))
	if !ok || string(fields["Name"]) != `"\u0041"` || string(fields["name"]) != `1` {
		t.Fatalf("DecodeObject valid = (%v, %t)", fields, ok)
	}
	if _, ok := DecodeObject([]byte(`{"item":null,"\u0069tem":false}`)); ok {
		t.Fatal("DecodeObject accepted duplicate escaped key")
	}
	first, ok := DecodeObject([]byte(`{"a":1} {"b":2}`))
	if ok || string(first["a"]) != `1` {
		t.Fatalf("DecodeObject trailing = (%v, %t), want first object with ok=false", first, ok)
	}

	if v, ok := DecodeString(json.RawMessage(`"hello"`)); !ok || v != "hello" {
		t.Fatalf("DecodeString valid = (%q, %t)", v, ok)
	}
	for _, raw := range []string{"", "null", "123", "true", `{"a":"b"}`} {
		if _, ok := DecodeString(json.RawMessage(raw)); ok {
			t.Errorf("DecodeString(%s) accepted non-string", raw)
		}
	}
}
