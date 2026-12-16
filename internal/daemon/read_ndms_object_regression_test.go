package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

const ndmsFixtureURL = "http://ndms.invalid/rci/show/example"

type ndmsFixtureTransport func(*http.Request) (*http.Response, error)

func (f ndmsFixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// ndmsFixtureBody records consumption and ownership at the HTTP boundary.
type ndmsFixtureBody struct {
	reader   io.Reader
	closeErr error
	reads    int
	bytes    int
	closes   int
}

func (b *ndmsFixtureBody) Read(p []byte) (int, error) {
	b.reads++
	n, err := b.reader.Read(p)
	b.bytes += n
	return n, err
}

func (b *ndmsFixtureBody) Close() error {
	b.closes++
	return b.closeErr
}

type ndmsFixtureReadFunc func([]byte) (int, error)

func (f ndmsFixtureReadFunc) Read(p []byte) (int, error) { return f(p) }

func assertNDMSObjectResult(t *testing.T, object map[string]json.RawMessage, reason string, want map[string]json.RawMessage, wantReason string) {
	t.Helper()
	if reason != wantReason || !reflect.DeepEqual(object, want) {
		t.Errorf("result = (%q, %q), want (%q, %q)", object, reason, want, wantReason)
	}
}

func readNDMSFixture(t *testing.T, ctx context.Context, status int, length int64, body *ndmsFixtureBody) (map[string]json.RawMessage, string) {
	t.Helper()
	client := &http.Client{Transport: ndmsFixtureTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.String() != ndmsFixtureURL || req.Body != nil {
			t.Errorf("request = %s %s, body present: %t", req.Method, req.URL, req.Body != nil)
		}
		return &http.Response{
			StatusCode:    status,
			Status:        "synthetic-status-detail",
			ContentLength: length,
			Body:          body,
		}, nil
	})}
	object, reason := readNDMSObject(ctx, client, ndmsFixtureURL)
	if body.closes != 1 {
		t.Errorf("response body closed %d times, want 1", body.closes)
	}
	return object, reason
}

func TestReadNDMSObjectStatus(t *testing.T) {
	for _, tt := range []struct {
		status int
		reason string
	}{
		{201, "api"}, {204, "api"}, {302, "api"}, {400, "api"},
		{401, "access"}, {403, "access"}, {404, "api"}, {499, "api"},
		{500, "read"}, {501, "api"}, {502, "read"}, {600, "read"},
	} {
		t.Run(strconv.Itoa(tt.status), func(t *testing.T) {
			body := &ndmsFixtureBody{reader: strings.NewReader(`{"detail":"synthetic-body-detail"}`)}
			// Status takes precedence over both the advertised size and body.
			object, reason := readNDMSFixture(t, context.Background(), tt.status, 1048577, body)
			assertNDMSObjectResult(t, object, reason, nil, tt.reason)
			if body.reads != 0 {
				t.Errorf("non-OK response body read %d times, want 0", body.reads)
			}
		})
	}
}

func TestReadNDMSObjectDecoding(t *testing.T) {
	for _, tt := range []struct {
		name, body, reason string
		want               map[string]json.RawMessage
	}{
		{name: "object", body: " \n{\"item\": {\"nested\": true},\"empty\":null}\t",
			want: map[string]json.RawMessage{"item": json.RawMessage(`{"nested": true}`), "empty": json.RawMessage("null")}},
		{name: "empty object", body: `{}`, want: map[string]json.RawMessage{}},
		{name: "empty response", reason: "format"},
		{name: "array", body: `[]`, reason: "format"},
		{name: "null", body: `null`, reason: "format"},
		{name: "truncated", body: `{"item":`, reason: "format"},
		{name: "invalid UTF-8", body: "{\"item\":\"\xff\"}", reason: "format"},
		{name: "duplicate field", body: `{"item":null,"\u0069tem":false}`, reason: "format"},
		{name: "trailing JSON", body: `{} {}`, reason: "format"},
		{name: "status error", body: `{"status":[{"status":"error","message":"synthetic-envelope-detail"}]}`, reason: "api"},
		{name: "status warning", body: `{"status":[{"status":"warning"}]}`, reason: "api"},
		{name: "status message", body: `{"item":{},"status":[{"status":"mess\u0061ge"},{"status":"warning"}]}`, reason: "api"},
		{name: "status null", body: `{"status":null}`, reason: "format"},
		{name: "status object", body: `{"status":{"status":"error"}}`, reason: "format"},
		{name: "status empty", body: `{"status":[]}`, reason: "format"},
		{name: "status scalar entry", body: `{"status":["error"]}`, reason: "format"},
		{name: "status missing level", body: `{"status":[{}]}`, reason: "format"},
		{name: "status non-string level", body: `{"status":[{"status":1}]}`, reason: "format"},
		{name: "status wrong case", body: `{"status":[{"status":"ERROR"}]}`, reason: "format"},
		{name: "status duplicate level", body: `{"status":[{"status":"error","status":"warning"}]}`, reason: "format"},
		{name: "status bad second entry", body: `{"status":[{"status":"message"},{"status":"unknown"}]}`, reason: "format"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body := &ndmsFixtureBody{reader: strings.NewReader(tt.body)}
			object, reason := readNDMSFixture(t, context.Background(), 200, int64(len(tt.body)), body)
			assertNDMSObjectResult(t, object, reason, tt.want, tt.reason)
		})
	}
}

func TestReadNDMSObjectSize(t *testing.T) {
	const limit = 1048576 // The accepted wire limit is 1 MiB.
	for _, tt := range []struct {
		name            string
		length          int64
		size, wantBytes int
		reason          string
	}{
		{"advertised size too large", limit + 1, 2, 0, "format"},
		{"advertised and actual at limit", limit, limit, limit, ""},
		{"unknown size at limit", -1, limit, limit, ""},
		{"unknown size one over", -1, limit + 1, limit + 1, "format"},
		{"understated size with more unread data", 2, limit + 32, limit + 1, "format"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Padding keeps the whole body valid JSON at either side of the limit.
			body := &ndmsFixtureBody{reader: strings.NewReader(`{}` + strings.Repeat(" ", tt.size-2))}
			object, reason := readNDMSFixture(t, context.Background(), 200, tt.length, body)
			var want map[string]json.RawMessage
			if tt.reason == "" {
				want = map[string]json.RawMessage{}
			}
			assertNDMSObjectResult(t, object, reason, want, tt.reason)
			if body.bytes != tt.wantBytes || (tt.wantBytes == 0 && body.reads != 0) {
				t.Errorf("body consumed %d bytes in %d reads, want %d bytes", body.bytes, body.reads, tt.wantBytes)
			}
		})
	}
}

func TestReadNDMSObjectLifetime(t *testing.T) {
	t.Run("bad URL does not reach transport", func(t *testing.T) {
		client := &http.Client{Transport: ndmsFixtureTransport(func(*http.Request) (*http.Response, error) {
			t.Error("malformed URL reached transport")
			return nil, errors.New("synthetic transport detail")
		})}
		object, reason := readNDMSObject(context.Background(), client, "http://%")
		assertNDMSObjectResult(t, object, reason, nil, "read")
	})
	t.Run("transport error is not exposed", func(t *testing.T) {
		client := &http.Client{Transport: ndmsFixtureTransport(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("synthetic transport detail")
		})}
		object, reason := readNDMSObject(context.Background(), client, ndmsFixtureURL)
		assertNDMSObjectResult(t, object, reason, nil, "read")
	})
	t.Run("in-flight request observes caller cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		client := &http.Client{Transport: ndmsFixtureTransport(func(req *http.Request) (*http.Response, error) {
			cancel()
			if err := req.Context().Err(); err != context.Canceled {
				t.Errorf("request context error = %v, want canceled", err)
			}
			return nil, context.Canceled
		})}
		object, reason := readNDMSObject(ctx, client, ndmsFixtureURL)
		assertNDMSObjectResult(t, object, reason, nil, "read")
	})
	t.Run("body read observes caller cancellation and still closes", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		body := &ndmsFixtureBody{}
		client := &http.Client{Transport: ndmsFixtureTransport(func(req *http.Request) (*http.Response, error) {
			body.reader = ndmsFixtureReadFunc(func(p []byte) (int, error) {
				cancel()
				if err := req.Context().Err(); err != context.Canceled {
					t.Errorf("request context error during body read = %v, want canceled", err)
				}
				return copy(p, `{}`), context.Canceled
			})
			return &http.Response{StatusCode: 200, ContentLength: -1, Body: body}, nil
		})}
		object, reason := readNDMSObject(ctx, client, ndmsFixtureURL)
		assertNDMSObjectResult(t, object, reason, nil, "read")
		if body.closes != 1 {
			t.Errorf("canceled response body closed %d times, want 1", body.closes)
		}
	})
	t.Run("read error takes precedence over partial bytes and close error", func(t *testing.T) {
		body := &ndmsFixtureBody{
			reader: ndmsFixtureReadFunc(func(p []byte) (int, error) {
				return copy(p, "\xff"), errors.New("synthetic read detail")
			}),
			closeErr: errors.New("synthetic close detail"),
		}
		object, reason := readNDMSFixture(t, context.Background(), 200, -1, body)
		assertNDMSObjectResult(t, object, reason, nil, "read")
	})
	t.Run("close error does not replace a decoded result", func(t *testing.T) {
		body := &ndmsFixtureBody{reader: strings.NewReader(`{}`), closeErr: errors.New("synthetic close detail")}
		object, reason := readNDMSFixture(t, context.Background(), 200, 2, body)
		assertNDMSObjectResult(t, object, reason, map[string]json.RawMessage{}, "")
	})
}
