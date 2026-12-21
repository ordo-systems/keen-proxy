package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRouterLabels(t *testing.T) {
	// Synthetic rows using the host-level fields observed on KeeneticOS 5.1.3.
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/rci/show/ip/hotspot", r.URL.Path)
		assert.Equal(t, http.MethodGet, r.Method)
		fmt.Fprint(w, `{"host":[{"mac":"02-00-00-00-00-AA","name":" Café 1 ","hostname":"laptop","interface":{"name":"LAN"}},
		{"mac":"02:00:00:00:00:bb","name":"Café 1"},null,{"mac":"bad","name":"Invalid"},
		{"mac":"02:00:00:00:00:cc","hostname":"phone","interface":{"name":"LAN"}},
		{"mac":"02:00:00:00:00:dd","name":"x\ny"}]}`)
	}))
	defer s.Close()
	got := readRouterLabels(t.Context(), s.Client(), s.URL)
	require.Equal(t, map[string]string{
		"02:00:00:00:00:aa": "Café 1",
		"02:00:00:00:00:bb": "Café 1",
	}, got)
}

func TestClientIdentityAtEvent(t *testing.T) {
	const a, b = "02:00:00:00:00:01", "02:00:00:00:00:02"
	ip := netip.MustParseAddr("192.0.2.2")
	now := time.Now()
	d := &Daemon{journals: journal.NewSet(""), deviceRuntime: deviceRuntime{neighbors: devices.Neighbors{Unique: map[string]devices.ARPBinding{a: {IP: ip}}}}}
	d.live.Store(&model.Config{Clients: []model.Client{{MAC: a, Name: "Applied"}}})
	freshUntil := now.Add(time.Minute)
	d.observedUntil = freshUntil
	d.observedOwners = devices.IPv4Owners(d.neighbors)
	d.opt.DeviceNames = func(context.Context, map[string]netip.Addr) map[string]devices.Name {
		return map[string]devices.Name{b: {Hostname: "local", Source: "dhcp"}}
	}
	d.readLabels = func(context.Context) map[string]string { return map[string]string{a: "Desk", b: "Phone"} }
	d.refreshDeviceNames(t.Context(), now)
	flow := adapter.InboundContext{Source: M.Socksaddr{Addr: ip, Port: 123}}
	d.onRoute(flow, nil, stats.RouteSelection{})
	// Even an applied name needs a fresh observation of the same owner.
	d.observedUntil = now.Add(-time.Second)
	d.publishClientsLocked(now)
	d.onRoute(flow, nil, stats.RouteSelection{})
	d.observedUntil = freshUntil
	d.neighbors.Unique = map[string]devices.ARPBinding{b: {IP: ip}}
	d.observedOwners = devices.IPv4Owners(d.neighbors)
	d.refreshDeviceNames(t.Context(), now)
	d.recordDNSBlock("example.org", "192.0.2.2:53", "filter")
	gotDevices := d.Devices()
	require.NotEmpty(t, gotDevices)
	require.Equal(t, "Phone", gotDevices[0].RouterLabel)
	require.Equal(t, "local", gotDevices[0].Hostname)
	d.neighbors.Unique[a] = devices.ARPBinding{IP: ip}
	d.observedOwners = devices.IPv4Owners(d.neighbors)
	d.refreshDeviceNames(t.Context(), now)
	d.recordDNSBlock("example.org", "192.0.2.2:53", "filter")
	rows := d.journals[journal.Routes].Find(journal.Query{}, nil).Entries
	require.Len(t, rows, 4)
	require.Empty(t, rows[0].ClientName)
	require.Equal(t, "Phone", rows[1].ClientName)
	require.Equal(t, "192.0.2.2:123", rows[2].Client)
	require.Empty(t, rows[2].ClientName)
	require.Equal(t, "Applied", rows[3].ClientName)
	delete(d.neighbors.Unique, a)
	d.observedOwners = devices.IPv4Owners(d.neighbors)
	d.labelsUntil = now.Add(-time.Second)
	d.publishClientsLocked(now)
	require.Equal(t, "local", d.clientName(ip))
	d.opt.NativeOpenWrt = true
	d.readLabels = func(context.Context) map[string]string {
		require.FailNow(t, "OpenWrt attempted RCI")
		return nil
	}
	d.refreshDeviceNames(t.Context(), now.Add(6*time.Minute))
	gotDevices = d.Devices()
	require.NotEmpty(t, gotDevices)
	require.Empty(t, gotDevices[0].RouterLabel)
	require.Equal(t, "local", gotDevices[0].Hostname)
}

func TestRouterLabelLifecycle(t *testing.T) {
	const mac = "02:00:00:00:00:aa"
	now := time.Now()
	d := &Daemon{cfg: &model.Config{Clients: []model.Client{{MAC: mac}}}}
	d.opt.DeviceNames = func(context.Context, map[string]netip.Addr) map[string]devices.Name { return nil }
	for i, tc := range []struct {
		labels map[string]string
		want   string
	}{
		{map[string]string{mac: "Desk"}, "Desk"},
		{map[string]string{mac: "Kitchen"}, "Kitchen"},
		{nil, "Kitchen"},
		{map[string]string{}, ""},
	} {
		d.readLabels = func(context.Context) map[string]string { return tc.labels }
		d.refreshDeviceNames(t.Context(), now.Add(time.Duration(i)*time.Minute))
		rows := d.Devices()
		if tc.want == "" {
			require.Empty(t, rows)
		} else {
			require.Len(t, rows, 1)
			require.Equal(t, tc.want, rows[0].RouterLabel)
			require.NotNil(t, rows[0].Online)
			require.False(t, *rows[0].Online)
			require.Empty(t, rows[0].RoutingSource)
		}
		require.Empty(t, d.cfg.Clients[0].Name, "discovery edited configuration")
	}
}

func TestStaleRoutingCannotReassignJournalNames(t *testing.T) {
	const mac = "02:00:00:00:00:01"
	ip := netip.MustParseAddr("192.0.2.2")
	d := &Daemon{opt: Options{ARPPath: filepath.Join(t.TempDir(), "arp"), WatchInterval: time.Minute}}
	d.live.Store(&model.Config{Clients: []model.Client{{MAC: mac, Name: "Old"}}})
	read := func(owner string) devices.Neighbors {
		require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte("header\n192.0.2.2 0x1 0x2 "+owner+" * lan\n"), 0600))
		return d.readNeighbors([]string{"lan"}, false)
	}
	d.neighbors = read(mac)
	d.publishClientsLocked(time.Now())
	require.Equal(t, "Old", d.clientName(ip), "no initial association")
	read("02:00:00:00:00:02") // New ARP observation; the compiler kept the old table.
	require.Empty(t, d.clientName(ip), "failed to invalidate old owner")
	d.publishClientsLocked(time.Now())
	require.Empty(t, d.clientName(ip), "rollback revived old owner")
}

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
				assert.Equal(t, http.MethodGet, req.Method)
				assert.Equal(t, "http://router-labels.invalid/rci/show/ip/hotspot", req.URL.String())
				if tt.status == 0 {
					return nil, errors.New("synthetic transport failure")
				}
				return &http.Response{
					StatusCode: tt.status,
					Body:       io.NopCloser(strings.NewReader(tt.body)),
				}, nil
			})}
			got := readRouterLabels(t.Context(), client, base)
			assert.Equal(t, 1, requests)
			assert.Equal(t, tt.want, got)
		})
	}
}
