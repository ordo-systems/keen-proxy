package daemon

import (
	"bytes"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplyNeighborRefreshRegression(t *testing.T) {
	const mac = "02:00:00:00:00:22"
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.21 0x1 0x2 02:00:00:00:00:22 * fixture-lan
192.0.2.22 0x1 0x2 02:00:00:00:00:22 * fixture-lan
192.0.2.23 0x1 0x2 02:00:00:00:00:33 * fixture-other
`
	oldIP := netip.MustParseAddr("192.0.2.20")
	old := devices.ARPBinding{IP: oldIP, Interface: "fixture-lan"}
	first := devices.ARPBinding{IP: netip.MustParseAddr("192.0.2.21"), Interface: "fixture-lan"}
	last := devices.ARPBinding{IP: netip.MustParseAddr("192.0.2.22"), Interface: "fixture-lan"}
	stale := devices.Neighbors{Unique: map[string]devices.ARPBinding{mac: old}}
	single := devices.Neighbors{
		Unique:  map[string]devices.ARPBinding{mac: last},
		Aliases: map[string][]devices.ARPBinding{mac: {first}},
	}
	multiple := devices.Neighbors{
		Unique:   map[string]devices.ARPBinding{},
		Multiple: map[string][]devices.ARPBinding{mac: {first, last}},
	}
	empty := devices.Neighbors{Unique: map[string]devices.ARPBinding{}}

	for _, tc := range []struct {
		name                             string
		save, off, pinned, missing       bool
		blocked, firstConfig, changedLAN bool
		changedPlan, pending, fenced     bool
		alreadyOff, multi, wantReject    bool
		want                             devices.Neighbors
	}{
		{name: "new_saved_off_requires_current_arp", save: true, off: true, want: single},
		{name: "new_saved_off_preserves_table_on_error", save: true, off: true, missing: true, pending: true, wantReject: true, want: stale},
		{name: "multi_lan_does_not_choose_an_ambiguous_ip", save: true, off: true, multi: true, want: multiple},
		{name: "existing_off_does_not_require_current_arp", save: true, off: true, alreadyOff: true, missing: true, want: stale},
		{name: "static_off_does_not_require_current_arp", save: true, off: true, pinned: true, missing: true, want: stale},
		{name: "saved_recovery_does_not_require_current_arp", off: true, missing: true, firstConfig: true, want: empty},
		{name: "unchanged_ingress_retains_table", save: true, missing: true, want: stale},
		{name: "blocked_startup", blocked: true, want: single},
		{name: "edited_lan", changedLAN: true, want: single},
		{name: "changed_eligible_interfaces", changedPlan: true, want: single},
		{name: "neighbor_update_pending", pending: true, want: single},
		{name: "bound_client_fence_pending", fenced: true, want: single},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "synthetic-arp")
			if !tc.missing {
				require.NoError(t, os.WriteFile(path, []byte(arp), 0o600))
			}
			var log bytes.Buffer
			prev, next := &model.Config{}, &model.Config{}
			prev.LAN.Interface, next.LAN.Interface = "fixture-lan", "fixture-lan"
			if tc.changedLAN {
				prev.LAN.Interface = "fixture-previous"
			}
			if tc.firstConfig {
				prev = nil
			}
			if tc.multi {
				next.LAN.AdditionalInterfaces = []string{"fixture-other"}
			}
			if tc.off {
				next.Clients = []model.Client{{MAC: mac, Name: "updated name", Mode: model.ModeOff}}
				if tc.pinned {
					next.Clients[0].IP = "192.0.2.22"
				}
			}
			if tc.alreadyOff {
				prev.Clients = []model.Client{{MAC: mac, Name: "old name", Mode: model.ModeOff}}
			}
			ingress := []string{"fixture-lan"} // Secondary LAN is configured but currently ineligible.
			d := &Daemon{
				cfg: prev,
				deviceRuntime: deviceRuntime{
					neighbors:               stale,
					observedOwners:          map[netip.Addr]string{oldIP: mac},
					observedUntil:           time.Now().Add(time.Hour),
					neighborUpdatePending:   tc.pending,
					boundClientFencePending: tc.fenced,
				},
				interceptionRuntime: interceptionRuntime{plan: netfilter.Plan{Interfaces: ingress}},
				opt:                 Options{ARPPath: path, WatchInterval: time.Hour},
				log:                 slog.New(slog.NewTextHandler(&log, nil)),
			}
			d.journalClients.Store(&clientSnapshot{
				observedUntil: d.observedUntil,
				owners:        map[netip.Addr]clientIdentity{oldIP: {manual: "old owner"}},
			})
			if tc.changedPlan {
				d.plan.Interfaces = []string{"fixture-previous"}
			}
			if tc.blocked {
				d.apply.startupBlocked = make(chan struct{})
			}

			d.mu.Lock()
			err := d.refreshApplyNeighborsLocked(next, ingress, tc.save)
			d.mu.Unlock()
			if tc.wantReject {
				assert.ErrorContains(t, err, "set a static IPv4 address", "missing ARP did not reject a new saved MAC-only exclusion safely: log=%q", log.String())
				assert.Contains(t, log.String(), "ARP read failed during device Apply", "missing ARP did not reject a new saved MAC-only exclusion safely: err=%v", err)
				assert.NotContains(t, log.String(), path, "ARP path leaked into Apply diagnostics")
				if err != nil {
					assert.NotContains(t, err.Error(), path, "ARP path leaked into Apply diagnostics")
				}
			} else {
				assert.NoError(t, err, "neighbor refresh rejected %s", tc.name)
			}
			assert.Equal(t, tc.want, d.neighbors, "routing neighbor table")
			wantOldName := ""
			if reflect.DeepEqual(tc.want, stale) && !tc.wantReject {
				wantOldName = "old owner"
			}
			assert.Equal(t, wantOldName, d.clientName(oldIP), "journal owner")
		})
	}
}
