package model

import (
	"net/netip"
	"strings"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/fakeip"
	"golang.org/x/net/idna"
)

// DNSRecord answers a client name with a fixed IPv4 address. Name is an exact
// name, or "*.suffix" for every name below suffix, but not suffix itself.
type DNSRecord struct {
	Name string `yaml:"name" json:"name"`
	IP   string `yaml:"ip" json:"ip"`
}

// LocalDNS is an immutable index of the configured records.
type LocalDNS struct {
	exact, wildcard map[string]netip.Addr
}

// LocalDNS indexes the valid records by normalized name.
func (d DNS) LocalDNS() LocalDNS {
	return NewLocalDNS(nil, d.Records)
}

// NewLocalDNS indexes base records first and then overrides on top so manual
// records always win over router-imported records on name collisions.
func NewLocalDNS(base, overrides []DNSRecord) LocalDNS {
	l := LocalDNS{exact: map[string]netip.Addr{}, wildcard: map[string]netip.Addr{}}
	l.add(base)
	l.add(overrides)
	return l
}

func (l *LocalDNS) add(records []DNSRecord) {
	for _, r := range records {
		name, wildcard, ok := parseDNSRecordName(r.Name)
		ip, ipOK := unicastIPv4(r.IP)
		switch {
		case !ok || !ipOK:
		case wildcard:
			l.wildcard[name] = ip
		default:
			l.exact[name] = ip
		}
	}
}

// FilterImportedDNSRecords normalizes and filters router-imported static DNS
// records. It keeps only exact (non-wildcard) valid DNS names with unicast IPv4
// addresses, excludes active FakeIP pool overlaps, and deduplicates by canonical
// lowercase name with first-valid-wins semantics.
func FilterImportedDNSRecords(raw []DNSRecord, fakeIPActive bool) []DNSRecord {
	out := make([]DNSRecord, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, r := range raw {
		name, wildcard, ok := parseDNSRecordName(r.Name)
		if !ok || wildcard {
			continue
		}
		ip, ipOK := unicastIPv4(r.IP)
		if !ipOK || (fakeIPActive && fakeip.Prefix.Contains(ip)) {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, DNSRecord{Name: name, IP: ip.String()})
	}
	return out
}

// Lookup prefers an exact record, then the wildcard with the longest suffix.
func (l LocalDNS) Lookup(name string) (netip.Addr, bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if ip, ok := l.exact[name]; ok {
		return ip, true
	}
	if len(l.wildcard) == 0 {
		return netip.Addr{}, false
	}
	// NextLabel skips escaped dots, which belong to a label of the queried name.
	for next, end := dns.NextLabel(name, 0); !end; next, end = dns.NextLabel(name, next) {
		if ip, ok := l.wildcard[name[next:]]; ok {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

// parseDNSRecordName returns the lowercase punycode name without the wildcard
// label. A numeric last label is rejected because clients parse it as an address.
func parseDNSRecordName(raw string) (name string, wildcard, ok bool) {
	raw, wildcard = strings.CutPrefix(raw, "*.")
	name, err := idna.Lookup.ToASCII(strings.TrimSuffix(raw, "."))
	name = strings.ToLower(name)
	last := name[strings.LastIndex(name, ".")+1:]
	ok = err == nil && plainDNSName(name) && strings.Trim(last, "0123456789") != "" &&
		(!wildcard || len(name) <= 253-len("*."))
	return name, wildcard, ok
}

// validateRecords reports positions only: names and addresses are private.
func (d DNS) validateRecords(add func(string, ...any)) {
	type key struct {
		name     string
		wildcard bool
	}
	seen := map[key]int{}
	for i, r := range d.Records {
		if _, ok := unicastIPv4(r.IP); !ok {
			add("dns.records[%d].ip: expected a unicast IPv4 address", i)
		}
		name, wildcard, ok := parseDNSRecordName(r.Name)
		if !ok {
			add("dns.records[%d].name: expected a DNS name or *.suffix", i)
			continue
		}
		k := key{name, wildcard}
		if first, dup := seen[k]; dup {
			add("dns.records[%d].name: duplicates dns.records[%d]", i, first)
			continue
		}
		seen[k] = i
	}
}

// validateRecordsOutsideFakeIP keeps real hosts out of the active synthetic pool.
func (d DNS) validateRecordsOutsideFakeIP(add func(string, ...any)) {
	for i, r := range d.Records {
		if ip, ok := unicastIPv4(r.IP); ok && fakeip.Prefix.Contains(ip) {
			add("dns.records[%d].ip: %v", i, ErrFakeIPPoolConflict)
		}
	}
}

// unicastIPv4 accepts a literal global, private, or link-local unicast address.
func unicastIPv4(raw string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(raw)
	return ip, err == nil && ip.Is4() && (ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast())
}
