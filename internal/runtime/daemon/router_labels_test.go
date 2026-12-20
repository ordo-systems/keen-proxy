package daemon

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

func TestRouterLabels(t *testing.T) {
	// Synthetic rows using the host-level fields observed on KeeneticOS 5.1.3.
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rci/show/ip/hotspot" || r.Method != "GET" {
			t.Error(r.URL.Path)
		}
		fmt.Fprint(w, `{"host":[{"mac":"02-00-00-00-00-AA","name":" Café 1 ","hostname":"laptop","interface":{"name":"LAN"}},
		{"mac":"02:00:00:00:00:bb","name":"Café 1"},null,{"mac":"bad","name":"Invalid"},
		{"mac":"02:00:00:00:00:cc","hostname":"phone","interface":{"name":"LAN"}},
		{"mac":"02:00:00:00:00:dd","name":"x\ny"}]}`)
	}))
	defer s.Close()
	got := readRouterLabels(t.Context(), s.Client(), s.URL)
	if len(got) != 2 || got["02:00:00:00:00:aa"] != "Café 1" || got["02:00:00:00:00:bb"] != "Café 1" {
		t.Fatal(got)
	}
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
	if got := d.Devices()[0]; got.RouterLabel != "Phone" || got.Hostname != "local" {
		t.Fatal(got)
	}
	d.neighbors.Unique[a] = devices.ARPBinding{IP: ip}
	d.observedOwners = devices.IPv4Owners(d.neighbors)
	d.refreshDeviceNames(t.Context(), now)
	d.recordDNSBlock("example.org", "192.0.2.2:53", "filter")
	rows := d.journals[journal.Routes].Find(journal.Query{}, nil).Entries
	if len(rows) != 4 || rows[0].ClientName != "" || rows[1].ClientName != "Phone" ||
		rows[2].Client != "192.0.2.2:123" || rows[2].ClientName != "" || rows[3].ClientName != "Applied" {
		t.Fatal(rows)
	}
	delete(d.neighbors.Unique, a)
	d.observedOwners = devices.IPv4Owners(d.neighbors)
	d.labelsUntil = now.Add(-time.Second)
	d.publishClientsLocked(now)
	if got := d.clientName(ip); got != "local" {
		t.Fatal(got)
	}
	d.opt.NativeOpenWrt = true
	d.readLabels = func(context.Context) map[string]string { t.Fatal("OpenWrt attempted RCI"); return nil }
	d.refreshDeviceNames(t.Context(), now.Add(6*time.Minute))
	if got := d.Devices()[0]; got.RouterLabel != "" || got.Hostname != "local" {
		t.Fatal(got)
	}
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
			if len(rows) != 0 {
				t.Fatal(rows)
			}
		} else if len(rows) != 1 || rows[0].RouterLabel != tc.want || rows[0].Online == nil || *rows[0].Online || rows[0].RoutingSource != "" {
			t.Fatal(rows)
		}
		if d.cfg.Clients[0].Name != "" {
			t.Fatal("discovery edited configuration")
		}
	}
}

func TestStaleRoutingCannotReassignJournalNames(t *testing.T) {
	const mac = "02:00:00:00:00:01"
	ip := netip.MustParseAddr("192.0.2.2")
	d := &Daemon{opt: Options{ARPPath: filepath.Join(t.TempDir(), "arp"), WatchInterval: time.Minute}}
	d.live.Store(&model.Config{Clients: []model.Client{{MAC: mac, Name: "Old"}}})
	read := func(owner string) devices.Neighbors {
		if err := os.WriteFile(d.opt.ARPPath, []byte("header\n192.0.2.2 0x1 0x2 "+owner+" * lan\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return d.readNeighbors([]string{"lan"}, false)
	}
	d.neighbors = read(mac)
	d.publishClientsLocked(time.Now())
	if d.clientName(ip) != "Old" {
		t.Fatal("no initial association")
	}
	read("02:00:00:00:00:02") // New ARP observation; the compiler kept the old table.
	if d.clientName(ip) != "" {
		t.Fatal("failed to invalidate old owner")
	}
	d.publishClientsLocked(time.Now())
	if d.clientName(ip) != "" {
		t.Fatal("rollback revived old owner")
	}
}
