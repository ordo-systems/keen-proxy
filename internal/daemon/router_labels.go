package daemon

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode"

	"github.com/ordo-systems/keen-proxy/internal/devices"
)

// Unlike the configured policy table, the runtime table has host-level labels.
// The endpoint is optional: don't log failures on unsupported firmware.
// A failed poll retains labels until expiry; absent or invalid rows clear them.
func readRouterLabels(ctx context.Context, client *http.Client, base string) map[string]string {
	ctx, cancel := context.WithTimeout(ctx, ndmsTimeout)
	defer cancel()
	obj, reason := readNDMSObject(ctx, client, base+"/rci/show/ip/hotspot")
	var rows []json.RawMessage
	if reason != "" || json.Unmarshal(obj["host"], &rows) != nil || rows == nil {
		return nil
	}
	labels := make(map[string]string)
	for _, raw := range rows {
		if mac, name := parseRouterLabel(raw); name != "" {
			labels[mac.String()] = name
		}
	}
	return labels
}

// parseRouterLabel validates the wire name before trimming display whitespace.
func parseRouterLabel(raw json.RawMessage) (net.HardwareAddr, string) {
	row, ok := ndmsObject(raw)
	if !ok {
		return nil, ""
	}
	value, _ := ndmsString(row["mac"])
	mac, err := net.ParseMAC(value)
	name, _ := ndmsString(row["name"])
	if err != nil || len(mac) != 6 || len(name) > 253 || strings.IndexFunc(name, unsafeLabelRune) >= 0 {
		return nil, ""
	}
	return mac, strings.TrimSpace(name)
}

func unsafeLabelRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == '\u2028' || r == '\u2029' || r == '\ufffd'
}

type clientSnapshot struct {
	observedUntil time.Time
	labelsUntil   time.Time
	owners        map[netip.Addr]clientIdentity
}

type clientIdentity struct {
	manual, label string
	local         cachedDeviceName
}

// Publish only unambiguous observed owners. Never resolve a historical address
// against today's devices, or take the daemon lock from a traffic callback.
func (d *Daemon) publishClientsLocked(now time.Time) {
	manual := d.journalManualClientNames()
	snapshot := clientSnapshot{observedUntil: d.observedUntil, labelsUntil: d.labelsUntil, owners: make(map[netip.Addr]clientIdentity)}
	for ip, mac := range devices.IPv4Owners(d.neighbors) {
		if mac == "" || d.observedOwners[ip] != mac {
			continue
		}
		item := clientIdentity{manual: manual[mac], label: d.routerLabels[mac]}
		if cached, ok := d.deviceNames[mac]; ok && cached.ip == ip && now.Before(cached.expires) {
			item.local = cached
		}
		snapshot.owners[ip] = item
	}
	d.journalClients.Store(&snapshot)
}

// journalManualClientNames indexes configured names that can safely enter an event.
func (d *Daemon) journalManualClientNames() map[string]string {
	manual := map[string]string{}
	if cfg := d.live.Load(); cfg != nil {
		for _, c := range cfg.Clients {
			// A large imported name must not evict the event from the journal.
			if mac, err := net.ParseMAC(c.MAC); err == nil && len(c.Name) <= 253 && strings.IndexFunc(c.Name, unsafeLabelRune) < 0 {
				manual[mac.String()] = c.Name
			}
		}
	}
	return manual
}

func (d *Daemon) clientName(ip netip.Addr) string {
	snapshot := d.journalClients.Load()
	now := time.Now()
	if snapshot == nil || !now.Before(snapshot.observedUntil) {
		return ""
	}
	item := snapshot.owners[ip.Unmap()]
	if item.manual != "" {
		return item.manual
	}
	if item.label != "" && now.Before(snapshot.labelsUntil) {
		return item.label
	}
	if now.Before(item.local.expires) {
		return item.local.name.Hostname
	}
	return ""
}
