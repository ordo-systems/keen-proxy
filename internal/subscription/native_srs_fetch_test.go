package subscription

import (
	"io"
	"math"
	"net/http"
	"strings"
	"testing"
)

func TestFetchNativeSRSRejectsUnsafeURL(t *testing.T) {
	for _, tc := range []struct{ url, want string }{
		{"http://files.example/private-token", "HTTPS"},
		{"https://user:private-token@files.example/set.srs", "without credentials"},
		{"https://:443/private-token", "HTTPS"},
		{"https://127.0.0.1/private-token", "destination is not allowed"},
		{"https://[::1]/private-token", "destination is not allowed"},
	} {
		body, err := FetchNativeSRS(t.Context(), tc.url, 1024, nil)
		assertNativeSRSFailure(t, body, err, tc.want)
	}
}

func TestFetchNativeSRSRedirects(t *testing.T) {
	for _, tc := range []struct{ name, location, wantError string }{
		{"relative HTTPS", "/set.srs", ""},
		{"cross-origin HTTPS", "https://cdn.example/set.srs", ""},
		{"HTTP downgrade", "http://cdn.example/private-token", "redirect"},
		{"same-origin credentials", "https://user:private-token@files.example/set.srs", "redirect"},
		{"cross-origin credentials", "https://user:private-token@cdn.example/set.srs", "redirect"},
		{"non-public host", "https://127.0.0.1/private-token", "destination is not allowed"},
		{"invalid location", "https://cdn.example/%zz/private-token", "redirect"},
		{"redirect loop", "/download?token=private-token", "redirect"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newFeedClient(nil, PublicOnly)
			guarded := client.Transport
			requests := 0
			client.Transport = nativeSRSRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				requests++
				if req.URL.Scheme != "https" || req.URL.User != nil {
					t.Fatal("an unsafe redirect reached the transport")
				}
				for _, header := range []string{"Referer", "Authorization", "Cookie", "X-Hwid"} {
					if req.Header.Get(header) != "" {
						t.Errorf("unexpected request header %s", header)
					}
				}
				switch req.URL.Hostname() {
				case "files.example", "cdn.example":
					if req.URL.Path == "/set.srs" {
						return nativeSRSResponse("SRS", "application/octet-stream"), nil
					}
					return &http.Response{
						StatusCode: http.StatusFound,
						Header: http.Header{
							"Location":   {tc.location},
							"Set-Cookie": {"token=private-token"},
						},
						Body: http.NoBody,
					}, nil
				case "127.0.0.1":
					return guarded.RoundTrip(req)
				default:
					t.Fatalf("unexpected redirect host %q", req.URL.Hostname())
					return nil, nil
				}
			})
			body, err := fetchNativeSRS(t.Context(), "https://files.example/download?token=private-token", 1024, client)
			if tc.wantError != "" {
				assertNativeSRSFailure(t, body, err, tc.wantError)
				if tc.name == "redirect loop" && requests != maxFeedRedirects+1 {
					t.Fatalf("redirect loop made %d requests, want %d", requests, maxFeedRedirects+1)
				}
			} else if err != nil || string(body) != "SRS" || requests != 2 {
				t.Fatalf("fetch = %q, %v in %d requests; want SRS in two requests", body, err, requests)
			}
		})
	}
}

func TestFetchNativeSRSResponse(t *testing.T) {
	for _, tc := range []struct {
		name, body, media, wantError string
		limit                        int64
	}{
		{"exact limit", "SRS1234", "application/octet-stream", "", 7},
		{"maximum limit", "SRS1234", "application/octet-stream", "", math.MaxInt64},
		{"stream over limit", "SRS12345", "application/octet-stream", "exceeds 7 bytes", 7},
		{"HTML content type", "login", "text/html; charset=UTF-8", "use a raw HTTPS URL", 1024},
		{"mislabeled HTML", "\xef\xbb\xbf\n<!doctype html><title>Login</title>", "application/octet-stream", "use a raw HTTPS URL", 1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: nativeSRSRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if _, ok := req.Context().Deadline(); !ok {
					t.Error("download request has no deadline")
				}
				return nativeSRSResponse(tc.body, tc.media), nil
			})}
			body, err := fetchNativeSRS(t.Context(), "https://files.example/private-token", tc.limit, client)
			if tc.wantError != "" {
				assertNativeSRSFailure(t, body, err, tc.wantError)
			} else if err != nil || string(body) != tc.body {
				t.Fatalf("fetch = %q, %v; want %q", body, err, tc.body)
			}
		})
	}
}

func TestFetchNativeSRSRequiresPositiveLimit(t *testing.T) {
	client := &http.Client{Transport: nativeSRSRoundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("download started without a positive limit")
		return nil, nil
	})}
	body, err := fetchNativeSRS(t.Context(), "https://files.example/private-token", 0, client)
	assertNativeSRSFailure(t, body, err, "positive byte limit")
}

func assertNativeSRSFailure(t *testing.T, body []byte, err error, want string) {
	t.Helper()
	if len(body) != 0 || err == nil || !strings.Contains(err.Error(), want) ||
		strings.Contains(err.Error(), "private-token") || strings.Contains(err.Error(), "://") {
		t.Fatalf("fetch = %d bytes, %v; want a sanitized %q error", len(body), err, want)
	}
}

func nativeSRSResponse(body, media string) *http.Response {
	return &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": {media}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: -1,
	}
}

type nativeSRSRoundTripFunc func(*http.Request) (*http.Response, error)

func (fn nativeSRSRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}
