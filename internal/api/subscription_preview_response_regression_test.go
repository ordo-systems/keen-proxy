package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
)

type previewResponseDaemon struct {
	Daemon
	body     string
	userinfo *subscription.Userinfo
	err      error
}

func (d previewResponseDaemon) FetchSubscription(_ context.Context, url string, _ bool, _ string, _ subscription.DestinationPolicy) ([]byte, *subscription.Userinfo, error) {
	if url != "https://feed.invalid/list" {
		return nil, nil, errors.New("unknown fixture URL")
	}
	return []byte(d.body), d.userinfo, d.err
}

func TestSubscriptionPreviewResponseRegression(t *testing.T) {
	const request = `{"url":" https://feed.invalid/list "}`
	for _, tc := range []struct {
		name    string
		request string
		feed    previewResponseDaemon
		status  int
		want    string
	}{
		{
			name: "ordered_link_preview", request: request,
			feed: previewResponseDaemon{
				body:     "provider notice\nsocks5://192.0.2.10:1080#North\nsocks5://192.0.2.11:2080#South",
				userinfo: &subscription.Userinfo{Upload: 5, Download: 17, Total: 256, Expire: 12345},
			},
			status: http.StatusOK,
			want: `{"servers":[
				{"name":"North","type":"link","protocol":"socks","server":"192.0.2.10","port":1080},
				{"name":"South","type":"link","protocol":"socks","server":"192.0.2.11","port":2080}],
				"userinfo":{"upload":5,"download":17,"total":256,"expire":12345}}`,
		},
		{
			name: "raw_preview_without_accounting", request: request,
			feed:   previewResponseDaemon{body: `[{"tag":"East","type":"socks","server":"192.0.2.12","server_port":3080,"version":"5"}]`},
			status: http.StatusOK,
			want:   `{"servers":[{"name":"East","type":"singbox","protocol":"socks","server":"192.0.2.12","port":3080}],"userinfo":null}`,
		},
		{
			name: "malformed_request", request: `{"url":`, status: http.StatusBadRequest,
			want: `{"error":"invalid request"}`,
		},
		{
			name: "feed_unavailable", request: request,
			feed: previewResponseDaemon{err: errors.New("fixture feed unavailable")}, status: http.StatusUnprocessableEntity,
			want: `{"error":"fixture feed unavailable"}`,
		},
		{
			name: "empty_feed", request: request, status: http.StatusUnprocessableEntity,
			want: `{"error":"subscription response is empty"}`,
		},
		{
			name: "unsupported_profile_parameters", request: request,
			feed:   previewResponseDaemon{body: `[{"tag":"East","type":"socks","server":"192.0.2.12","server_port":3080,"version":"unknown"}]`},
			status: http.StatusUnprocessableEntity,
			want:   `{"error":"core rejected connection parameters: check type, required fields, and keys"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := Server{D: tc.feed}
			r := httptest.NewRequest(http.MethodPost, "/api/subscriptions/preview", strings.NewReader(tc.request))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			s.subscriptionPreview(w, r)

			var got, want any
			if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != tc.status || !reflect.DeepEqual(got, want) {
				t.Fatalf("preview = status %d, body %s (decode: %v); want status %d, body %s", w.Code, w.Body, err, tc.status, tc.want)
			}
		})
	}
}
