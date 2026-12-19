package daemon

import (
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestRouterLabelsParseRegression(t *testing.T) {
	const base = "http://router-labels.invalid"
	maxName := strings.Repeat("x", 251) + "\u00e9" // 253 bytes, not runes.
	for _, tt := range []struct {
		name   string
		status int
		body   string
		want   map[string]string
	}{
		{name: "transport_failure"},
		{name: "http_failure", status: http.StatusNotImplemented, body: `{"host":[]}`},
		{name: "invalid_json", status: http.StatusOK, body: `{"host":[`},
		{name: "missing_rows", status: http.StatusOK, body: `{}`},
		{name: "null_rows", status: http.StatusOK, body: `{"host":null}`},
		{name: "non_array_rows", status: http.StatusOK, body: `{"host":{}}`},
		{name: "empty_rows", status: http.StatusOK, body: `{"host":[]}`, want: map[string]string{}},
		{
			name: "rejected_rows", status: http.StatusOK,
			body: `{"host":[null,7,
				{"mac":"invalid","name":"wrong MAC"},
				{"mac":"02:00:00:00:00:00:00:01","name":"EUI-64"},
				{"mac":"02:00:00:00:00:02","name":43},
				{"mac":"02:00:00:00:00:03","hostname":"not a label"},
				{"mac":"02:00:00:00:00:04","name":"\u2003 "},
				{"mac":"02:00:00:00:00:05","name":"\tcontrol before trimming"},
				{"mac":"02:00:00:00:00:06","name":"bidi\u202e"},
				{"mac":"02:00:00:00:00:07","name":"line\u2028separator"},
				{"mac":"02:00:00:00:00:08","name":"paragraph\u2029separator"},
				{"mac":"02:00:00:00:00:09","name":"replacement\ufffd"},
				{"mac":"02:00:00:00:00:0a","name":"first","name":"duplicate field"},
				{"mac":"02:00:00:00:00:0b","name":"` + maxName + `x"},
				{"mac":"02:00:00:00:00:0c","name":" ` + maxName + `"}]}`,
			want: map[string]string{},
		},
		{
			name: "normalized_rows", status: http.StatusOK,
			body: `{"host":[
				{"mac":"02-00-00-00-00-AA","name":"First"},
				{"mac":"02:00:00:00:00:BB","name":"` + maxName + `"},
				null,
				{"mac":"0200.0000.00aa","name":"\u2003 Caf\u00e9  Desk \u00a0"},
				{"mac":"02:00:00:00:00:aa","name":" "},
				{"mac":"02-00-00-00-00-AA","name":"\tRejected"}]}`,
			want: map[string]string{
				"02:00:00:00:00:aa": "Caf\u00e9  Desk",
				"02:00:00:00:00:bb": maxName,
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			requests := 0
			client := &http.Client{Transport: ndmsFixtureTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				if req.Method != http.MethodGet || req.URL.String() != "http://router-labels.invalid/rci/show/ip/hotspot" {
					t.Errorf("request = %s %s, want GET hotspot", req.Method, req.URL)
				}
				if tt.status == 0 {
					return nil, errors.New("synthetic transport failure")
				}
				return &http.Response{
					StatusCode: tt.status,
					Body:       io.NopCloser(strings.NewReader(tt.body)),
				}, nil
			})}
			got := readRouterLabels(t.Context(), client, base)
			if requests != 1 {
				t.Errorf("requests = %d, want 1", requests)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("labels = %#v, want %#v", got, tt.want)
			}
		})
	}
}
