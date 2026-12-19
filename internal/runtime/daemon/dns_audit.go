package daemon

import (
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

// DNSInfo summarizes the latest DNS route and cumulative fallback and block counts.
type DNSInfo struct {
	Route     string    `json:"route"`
	Checked   time.Time `json:"checked"`
	Fallbacks uint64    `json:"fallbacks"`
	Blocked   uint64    `json:"blocked"`
}

// DNSInfo returns the last resolver check under the feature-state lock.
func (d *Daemon) DNSInfo() DNSInfo { d.featureMu.Lock(); defer d.featureMu.Unlock(); return d.dnsInfo }

// recordUDPFallbackAttempt opens one audit episode even if the resolver never answers.
func (d *Daemon) recordUDPFallbackAttempt(epoch uint64) {
	d.featureMu.Lock()
	if epoch != d.dnsStatusEpoch {
		d.featureMu.Unlock()
		return
	}
	first := !d.dnsUDPAttempted
	d.dnsUDPAttempted = true
	d.featureMu.Unlock()
	if first {
		d.audit("dns", "Unencrypted DNS fallback attempted", "dns", "warn", "Neither encrypted DNS route responded")
	}
}

// retireDNSStatus rejects late protected lookups on a closed resolver. The
// optional UDP route and episode are per-policy, unlike lifetime counters.
func (d *Daemon) retireDNSStatus(udp bool) {
	d.featureMu.Lock()
	d.dnsStatusEpoch++
	if udp {
		d.dnsUDPAttempted = false
		d.dnsInfo.Route, d.dnsInfo.Checked = "", time.Time{}
	}
	d.featureMu.Unlock()
}

// recordDNSRoute counts successful fallbacks and journals the return to encrypted DNS.
func (d *Daemon) recordDNSRoute(epoch uint64, route string) {
	d.featureMu.Lock()
	if epoch != d.dnsStatusEpoch {
		d.featureMu.Unlock()
		return
	}
	prev := d.dnsInfo.Route
	d.dnsInfo.Route = route
	d.dnsInfo.Checked = time.Now()
	directFallback := route == "direct-fallback"
	if directFallback || route == "udp-fallback" {
		d.dnsInfo.Fallbacks++
	}
	encryptedRecovered := d.dnsUDPAttempted && (directFallback || strings.HasPrefix(route, "connection:"))
	if encryptedRecovered {
		d.dnsUDPAttempted = false
	}
	d.featureMu.Unlock()
	d.auditDNSRouteTransition(prev, route, encryptedRecovered)
}

// auditDNSRouteTransition gives encrypted recovery priority over route-change diagnostics.
func (d *Daemon) auditDNSRouteTransition(prev, route string, encryptedRecovered bool) {
	switch {
	case encryptedRecovered:
		d.audit("dns", "Encrypted DNS restored", "dns", "ok", "An encrypted DNS route responded")
	case prev == route:
		return
	case route == "direct-fallback":
		d.audit("dns", "Direct DNS fallback", "dns", "warn", "DNS tunnel did not respond: requests went directly to the encrypted resolver")
	case prev == "direct-fallback" && route != "udp-fallback":
		d.audit("dns", "Restore selected DNS route", "dns", "ok", route)
	}
}

// recordDNSBlock counts and journals a blocked client DNS request.
func (d *Daemon) recordDNSBlock(name, client, source string) {
	clientName := d.clientName(M.ParseSocksaddr(client).Addr)
	d.featureMu.Lock()
	d.dnsInfo.Blocked++
	d.featureMu.Unlock()
	d.journals[journal.Routes].Add(journal.Entry{
		Host:       stats.HostOf(adapter.InboundContext{Domain: name}),
		Client:     client,
		ClientName: clientName,
		Network:    "dns",
		Outbound:   "block",
		Source:     source,
		Rule:       "DNS: " + source,
	})
}
