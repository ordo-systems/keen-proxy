package daemon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNDMSReadSnapshot(t *testing.T) {
	const emptyHosts = `{"host":[]}`
	const catalog = `{"Policy1":{"description":"Other"},"Policy0":{"description":"Selected","mark":1}}`
	for _, tc := range []struct{ name, catalog, hotspot, reason string }{
		{"empty", `{}`, emptyHosts, ""},
		{"known", catalog, `{"host":[{"mac":"02-00-00-00-00-01","policy":"Policy0"},{"mac":"02:00:00:00:00:02"}]}`, ""},
		{"missing host", catalog, `{}`, ndmsFormat},
		{"live list", catalog, `[{"mac":"02:00:00:00:00:01"}]`, ndmsFormat},
		{"null host", catalog, `{"host":null}`, ndmsFormat},
		{"duplicate host field", catalog, `{"host":[{}],"host":[]}`, ndmsFormat},
		{"missing mac", catalog, `{"host":[{"policy":"Policy0"}]}`, ndmsFormat},
		{"malformed mac", catalog, `{"host":[{"mac":"unparseable"}]}`, ndmsFormat},
		{"duplicate mac", catalog, `{"host":[{"mac":"02-00-00-00-00-01"},{"mac":"02:00:00:00:00:01","policy":"Policy0"}]}`, ndmsFormat},
		{"unresolved policy", catalog, `{"host":[{"mac":"02:00:00:00:00:01","policy":"Policy2"}]}`, ndmsFormat},
		{"null policy", catalog, `{"host":[{"mac":"02:00:00:00:00:01","policy":null}]}`, ndmsFormat},
		{"invalid catalog row", `{"Policy0":{"description":false}}`, emptyHosts, ndmsFormat},
		{"null catalog row", `{"Policy0":null}`, emptyHosts, ndmsFormat},
		{"duplicate catalog ID", `{"Policy0":{},"Policy0":{"description":"Other"}}`, emptyHosts, ndmsFormat},
		{"RCI error", `{"status":[{"status":"error","message":"private"}]}`, emptyHosts, ndmsAPI},
		{"malformed RCI error", catalog, `{"status":[{"status":true}],"host":[]}`, ndmsFormat},
		{"oversized", catalog, strings.Repeat(" ", ndmsBodyLimit+1) + emptyHosts, ndmsFormat},
		{"trailing document", catalog, emptyHosts + `{}`, ndmsFormat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL)
				}
				switch r.URL.Path {
				case ndmsCatalogPath:
					_, _ = w.Write([]byte(tc.catalog))
				case ndmsHotspotPath:
					_, _ = w.Write([]byte(tc.hotspot))
				default:
					t.Errorf("unexpected RCI path: %s", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			snapshot, reason := readNDMSSnapshot(context.Background(), newNDMSClient(), server.URL)
			if reason != tc.reason {
				t.Fatalf("reason = %q, want %q", reason, tc.reason)
			}
			if tc.name == "known" {
				if len(snapshot.policies) != 2 || snapshot.policies[0] != (NDMSPolicy{ID: "Policy0", Name: "Selected"}) {
					t.Fatalf("catalog = %+v", snapshot.policies)
				}
				if policy, known := snapshot.hosts["02:00:00:00:00:02"]; !known || policy != "" || snapshot.hosts["02:00:00:00:00:01"] != "Policy0" {
					t.Fatalf("hosts = %+v", snapshot.hosts)
				}
			}
			if tc.name == "empty" && (snapshot.policies == nil || len(snapshot.policies) != 0 || len(snapshot.hosts) != 0) {
				t.Fatalf("empty snapshot = %+v", snapshot)
			}
		})
	}
}

func TestNDMSReadDoesNotUseProxyOrRedirect(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	for _, tc := range []struct {
		status int
		reason string
	}{
		{http.StatusMovedPermanently, ndmsAPI},
		{http.StatusUnauthorized, ndmsAccess},
		{http.StatusForbidden, ndmsAccess},
		{http.StatusNotFound, ndmsAPI},
		{http.StatusInternalServerError, ndmsRead},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != ndmsCatalogPath {
				t.Errorf("followed redirect or read after failure: %s", r.URL.Path)
			}
			w.Header().Set("Location", "/redirect")
			w.WriteHeader(tc.status)
		}))
		client := newNDMSClient()
		if client.Transport.(*http.Transport).Proxy != nil {
			t.Fatal("transport must not consult environment proxies")
		}
		_, reason := readNDMSSnapshot(context.Background(), client, server.URL)
		server.Close()
		if reason != tc.reason {
			t.Errorf("HTTP %d: reason = %q, want %q", tc.status, reason, tc.reason)
		}
	}
}
