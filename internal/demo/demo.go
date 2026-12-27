// Package demo implements an in-memory daemon for offline UI development (-ui-demo).
package demo

import (
	"context"
	"fmt"
	"hash/fnv"
	"math"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
)

// Demo implements the daemon API for offline UI development (-ui-demo).
// Configuration is validated and stored in memory without applying network changes.
type Demo struct {
	domainCache *domaincache.Cache
	mu          sync.Mutex
	cfg         *model.Config
	started     time.Time
	journals    journal.Set
	geoFetched  map[string]bool // synthetic remote databases available in this session
	updateNow   func() time.Time
	updates     *demoUpdates
}

// New seeds in-memory configuration, DNS observations, and synthetic journal activity.
func New(cfg *model.Config) *Demo {
	d := &Demo{domainCache: domaincache.New(time.Now), cfg: cfg, started: time.Now()}
	_ = d.syncGeoLocked("")
	demoResolve(d.domainCache, compile.DomainNames(cfg))
	d.startJournals(demoFirewallJSON)
	return d
}

// IsDemo reports that this daemon serves synthetic offline state.
func (*Demo) IsDemo() bool { return true }

// Config returns a detached copy for callers to edit safely.
func (d *Demo) Config() *model.Config {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cfg.Clone()
}

// Apply validates and retains the supplied configuration in memory without network effects.
func (d *Demo) Apply(ctx context.Context, cfg *model.Config) error {
	cfg.Defaults()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := cfg.ValidateDraftAgainst(func() *model.Config { return d.cfg }); err != nil {
		d.journals[journal.Audit].Add(journal.Entry{Actor: "user", Action: "Configuration rejected", Target: "config", Result: "error", Details: err.Error()})
		return err
	}
	if err := daemon.ValidateDNSRouterVPN(cfg, demoDNSVPN); err != nil {
		return err
	}
	if err := daemon.CheckPanelAccess(ctx, d.cfg, cfg); err != nil {
		d.journals[journal.Audit].Add(journal.Entry{Actor: "user", Action: "Configuration rejected", Target: "config", Result: "error", Details: err.Error()})
		return err
	}
	if err := daemon.ValidateDirectSources(cfg, d.DirectSources); err != nil {
		return err
	}
	d.cfg = cfg
	_ = d.syncGeoLocked("")
	demoResolve(d.domainCache, compile.DomainNames(cfg))
	d.journals[journal.Audit].Add(journal.Entry{Actor: "user", Action: "Apply configuration", Target: "config", Result: "ok", Details: "demo: configuration saved in memory"})
	return nil
}

// DirectSources exposes an offline fixture and never discloses host addresses in demo mode.
func (d *Demo) DirectSources() ([]daemon.DirectSourceAddress, error) {
	return []daemon.DirectSourceAddress{
		{Address: "192.168.7.1", Interface: "br0"},
		{Address: "192.168.50.1", Interface: "br-guest"},
		{Address: "198.51.100.78", Interface: "eth3"},
		{Address: "198.51.100.90", Interface: "eth3"},
		{Address: "2001:db8::90", Interface: "eth3"},
	}, nil
}

// NoTokenFrom returns the trusted-network policy of the current demo configuration.
func (d *Demo) NoTokenFrom() []netip.Prefix {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cfg.API.NoTokenPrefixes()
}

// FirewallStatus does not present demo policy as installed kernel state.
func (d *Demo) FirewallStatus(context.Context) daemon.FirewallStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	return daemon.FirewallStatus{Backend: d.cfg.Firewall.EffectiveBackend(), State: "unknown", Hooks: map[string]bool{}}
}

// Status synthesizes runtime observations for the configured connections.
func (d *Demo) Status(context.Context) daemon.Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	offset := 0
	st := daemon.Status{
		Started: d.started, Mode: string(d.cfg.Intercept.Mode), Connections: len(d.cfg.Connections),
		Groups: len(d.cfg.Groups), Clients: len(d.cfg.Clients), OnlineDevices: len(d.cfg.Clients) + 3,
		DNS: d.cfg.DNS.Listen, Firewall: true,
		RouterTimezone: "UTC", RouterUTCOffsetMinutes: &offset,
	}
	for _, g := range d.cfg.Groups {
		st.Entries += len(g.Entries)
	}
	st.GeoIP = d.statusGeoLocked()
	st.ConnCountries, st.Health = d.statusConnectionsLocked()
	st.Failover = d.statusFailoverLocked(st.Health)
	st.Subscriptions = d.demoSubscriptions()
	return st
}

// statusGeoLocked summarizes only the enabled databases present in the demo.
func (d *Demo) statusGeoLocked() daemon.GeoInfo {
	var geo daemon.GeoInfo
	for _, db := range d.cfg.GeoIP.Databases {
		if !db.Enabled || !d.geoPresent(db) {
			continue
		}
		if db.IsCategory() {
			geo.Categories++
			continue
		}
		geo.Active++
		if b, ok := geoip.FindBuiltin(db.ID); ok && b.Attribution != "" {
			geo.Attributions = append(geo.Attributions, daemon.GeoAttribution{Text: b.Attribution, URL: b.AttributionURL})
		}
	}
	if geo.Active > 0 {
		geo.Loaded, geo.Built, geo.Type = true, time.Now().Format("2006-01")+"-01", "Synthetic demo"
	} else {
		geo.Error = "no country databases are available"
	}
	return geo
}

// statusConnectionsLocked builds fresh observations in configuration order.
func (d *Demo) statusConnectionsLocked() (map[string]string, map[string]daemon.ConnHealth) {
	countries := map[string]string{}
	health := map[string]daemon.ConnHealth{}
	demoCountries := []string{"FI", "NL", "DE", "SE", "EE", "LV"}
	for i, c := range d.cfg.Connections {
		if issue := demoConnectionIssue(d.cfg, c.ID); issue != "" {
			health[c.ID] = daemon.ConnHealth{Error: issue}
			continue
		}
		countries[c.ID] = demoCountries[i%len(demoCountries)]
		health[c.ID] = d.statusHealthyConnection(i)
	}
	return countries, health
}

// statusFailoverLocked simulates the first connection's failure in its chain.
// Chain observations overwrite base health, with later chains taking precedence.
func (d *Demo) statusFailoverLocked(health map[string]daemon.ConnHealth) map[string]daemon.FailoverInfo {
	var failover map[string]daemon.FailoverInfo
	for _, c := range d.cfg.Connections {
		if c.Fallback == "" && demoConnectionIssue(d.cfg, c.ID) == "" {
			continue
		}
		if failover == nil {
			failover = map[string]daemon.FailoverInfo{}
		}
		chain := demoChain(d.cfg, c.ID)
		failover[c.ID] = daemon.FailoverInfo{Active: demoChainExit(d.cfg, c.ID, chain), Chain: chain}
		for j, m := range chain {
			switch m {
			case model.TargetDirect, model.TargetBlock:
				continue
			}
			h := d.statusHealthyConnection(j)
			if m == d.cfg.Connections[0].ID {
				h = daemon.ConnHealth{Checked: h.Checked, Since: time.Now().Add(-3 * time.Minute), Error: "dial tcp 203.0.113.10:51820: i/o timeout"}
			}
			health[m] = h
		}
	}
	return failover
}

// statusHealthyConnection models a successful probe at the given list position.
func (d *Demo) statusHealthyConnection(index int) daemon.ConnHealth {
	return daemon.ConnHealth{OK: true, Checked: time.Now().Add(-4 * time.Second), Since: d.started, Latency: int64(60 + 23*index)}
}

// Devices returns synthetic LAN neighbors for the client view.
func (d *Demo) Devices() []daemon.Device {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := []daemon.Device{
		{MAC: "a4:83:e7:10:20:30", IP: "192.168.7.21", RouterLabel: "Office printer", Hostname: "demo-printer", HostnameSource: "dhcp", RoutingSource: "network"},
		{MAC: "f0:18:98:44:55:66", IP: "192.168.7.35", Hostname: "demo-nas.local", HostnameSource: "dns", RoutingSource: "network"},
		{MAC: "3c:22:fb:77:88:99", IP: "192.168.7.52", RoutingSource: "network"},
	}
	printer, nas, missing := demoNDMSProfiles(d.cfg)
	if !missing && (printer.ID != "" || nas.ID != "") {
		out[0].Mode, out[0].RoutingSource = demoNDMSMode(d.cfg, printer), "ndms"
		out[1].Mode, out[1].RoutingSource = demoNDMSMode(d.cfg, nas), "ndms"
	}
	for i, c := range d.cfg.Clients {
		out = demoApplyDeviceClient(out, i, c)
	}
	return out
}

// demoApplyDeviceClient keeps the first row's address and overrides its routing
// only for a client with an explicit mode or target.
func demoApplyDeviceClient(out []daemon.Device, index int, c model.Client) []daemon.Device {
	mac := c.MAC
	if parsed, err := net.ParseMAC(mac); err == nil {
		mac = parsed.String()
	}
	j := slices.IndexFunc(out, func(dev daemon.Device) bool { return dev.MAC == mac })
	if j < 0 {
		ip := c.IP
		if ip == "" {
			ip = "192.168.7." + string(rune('1'+index%9)) + "0"
		}
		j = len(out)
		out = append(out, daemon.Device{MAC: mac, IP: ip, Mode: model.ModeInherit, RoutingSource: "network"})
	}
	out[j].Client = c.Name
	if c.Mode != model.ModeInherit || c.Target != "" {
		out[j].Mode, out[j].RoutingSource = c.Mode, "manual"
	}
	return out
}

// Synthetic NDMS policy identifiers used by the demo catalog and device projection.
const (
	NDMSPolicyVPN    = "ndms-policy-vpn"
	NDMSPolicyDirect = "ndms-policy-direct"
)

// The printer and NAS are known members of distinct synthetic router profiles.
// As on the router, a missing configured profile prevents accepting the overlay.
func demoNDMSProfiles(cfg *model.Config) (printer, nas model.NDMSProfile, missing bool) {
	for profile := range cfg.NDMSRoutingProfiles() {
		switch profile.ID {
		case NDMSPolicyDirect:
			printer = profile
		case NDMSPolicyVPN:
			nas = profile
		default:
			return model.NDMSProfile{}, model.NDMSProfile{}, true
		}
	}
	return printer, nas, false
}

func demoNDMSMode(cfg *model.Config, profile model.NDMSProfile) model.Mode {
	if profile.ID != "" && cfg.NDMSProfileParticipates(profile) {
		return model.ModeSplit
	}
	return model.ModeOff
}

// NDMSPolicy exposes a synthetic catalog without using the router.
func (d *Demo) NDMSPolicy() daemon.NDMSPolicyStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	status := daemon.NDMSPolicyStatus{
		State: "ready",
		Policies: []daemon.NDMSPolicy{
			{ID: NDMSPolicyVPN, Name: "With VPN"},
			{ID: NDMSPolicyDirect, Name: "Without VPN"},
		},
	}
	if _, _, missing := demoNDMSProfiles(d.cfg); missing {
		// An imported ID is absent from the catalog but the catalog itself is
		// valid, so the selector stays usable while no membership is applied.
		status.State, status.Reason = "stale", "policy_missing"
	}
	return status
}

func demoNDMSDNSRecords() []model.DNSRecord {
	return []model.DNSRecord{
		{Name: "router.home.arpa", IP: "192.168.1.1"},
		{Name: "printer.home.arpa", IP: "192.168.1.50"},
	}
}

func demoLocalDNS(cfg *model.Config) model.LocalDNS {
	if cfg == nil {
		return model.LocalDNS{}
	}
	if !cfg.DNS.NDMSRecords {
		return cfg.DNS.LocalDNS()
	}
	imported := model.FilterImportedDNSRecords(demoNDMSDNSRecords(), cfg.FakeIPActive())
	return model.NewLocalDNS(imported, cfg.DNS.Records)
}

// NDMSLocalDNS exposes synthetic router static DNS records without using the router.
func (d *Demo) NDMSLocalDNS(context.Context) daemon.NDMSDNSStatus {
	d.mu.Lock()
	fakeIP := d.cfg != nil && d.cfg.FakeIPActive()
	d.mu.Unlock()
	return daemon.NDMSDNSStatus{
		State:   "ready",
		Records: model.FilterImportedDNSRecords(demoNDMSDNSRecords(), fakeIP),
	}
}

// demoHosts supplies synthetic statistics with group domains routed to the
// selected connection and a few unrelated hosts.
func (d *Demo) demoHosts(tag string) []string {
	for _, cn := range d.cfg.Connections {
		if cn.ID == tag && demoConnectionIssue(d.cfg, tag) != "" {
			return nil
		}
	}
	var out []string
	for _, g := range d.cfg.Groups {
		if !g.Disabled && demoActive(d.cfg, d.cfg.GroupTarget(&g)) == tag {
			for e := range g.ActiveEntries() {
				host := strings.TrimPrefix(e, "*.")
				out = append(out, host, "www."+host)
			}
		}
	}
	if tag == "direct" {
		out = append(out, "ya.ru", "mail.ru", "vk.com", "gosuslugi.ru", "ozon.ru", "wb.ru", "avito.ru")
	}
	if len(out) == 0 {
		out = []string{"api.example.com", "cdn.example.net"}
	}
	return out
}

// demoActive mirrors the synthetic first-profile failure without reviving off profiles.
func demoActive(cfg *model.Config, target string) string {
	if target == model.TargetDirect || target == model.TargetBlock {
		return target
	}
	if s := cfg.SubscriptionByID(target); s != nil {
		members := cfg.ActiveSubscriptionMembers(s.ID)
		if s.Disabled || len(members) == 0 {
			return model.TargetBlock
		}
		if s.Mode == model.SubscriptionManual {
			if slices.Contains(members, s.Selected) {
				return s.Selected
			}
			return model.TargetBlock
		}
		return members[0]
	}
	return demoChainExit(cfg, target, demoChain(cfg, target))
}

// A typed detour uses the carrying tunnel itself, not its fallback.
func demoConnectionIssue(cfg *model.Config, id string) string {
	for i := range cfg.Connections {
		cn := &cfg.Connections[i]
		if cn.ID != id {
			continue
		}
		if cn.Disabled {
			return "connection is disabled"
		}
		if cn.Detour == "" {
			return ""
		}
		for j := range cfg.Connections {
			carrier := &cfg.Connections[j]
			if carrier.ID == cn.Detour && !carrier.Disabled {
				return ""
			}
		}
		return "detour carrier is unavailable"
	}
	return "connection is unavailable"
}

func demoChain(cfg *model.Config, target string) []string {
	chain := slices.DeleteFunc(cfg.ActiveChain(target), func(member string) bool {
		return member != model.TargetDirect && member != model.TargetBlock && demoConnectionIssue(cfg, member) != ""
	})
	if len(chain) == 0 {
		return append(chain, model.TargetBlock)
	}
	return chain
}

func demoChainExit(cfg *model.Config, target string, chain []string) string {
	if len(cfg.Connections) > 0 && cfg.Connections[0].ID == target && chain[0] == target && len(chain) > 1 {
		return chain[1]
	}
	return chain[0]
}

func seed(s string) float64 {
	h := fnv.New32a()
	h.Write([]byte(s))
	return float64(h.Sum32()%1000) / 1000
}

// Stats generates synthetic waves at different frequencies per connection
// for inspecting the UI without a router.
func (d *Demo) Stats(withSeries bool) stats.Snapshot {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	tags := []string{"direct"}
	for _, c := range d.cfg.Connections {
		if demoConnectionIssue(d.cfg, c.ID) != "" {
			continue
		}
		tags = append(tags, c.ID)
	}
	var snap stats.Snapshot
	for _, tag := range tags {
		k := seed(tag)
		hosts := d.demoHosts(tag)
		o := stats.Outbound{Tag: tag}
		for i := 899; i >= 0; i-- {
			t := now.Add(-time.Duration(i) * stats.SampleInterval)
			x := float64(t.Unix()) / 60
			wave := 0.5 + 0.5*math.Sin(x*(0.7+k)+k*10)
			burst := math.Max(0, math.Sin(x*(3.1+k*2)))
			p := stats.Point{
				T:      t.UnixMilli(),
				Unique: int(float64(len(hosts))*(0.3+0.7*wave)) + int(burst*4),
				Down:   (2e6 + 18e6*wave*wave + 30e6*math.Pow(burst, 8)) * (0.5 + k),
				Up:     (0.3e6 + 1.5e6*wave) * (0.5 + k),
			}
			o.PeakDown = math.Max(o.PeakDown, p.Down)
			o.PeakUniq = max(o.PeakUniq, p.Unique)
			o.DownTotal += int64(p.Down / 8 * stats.SampleInterval.Seconds())
			o.UpTotal += int64(p.Up / 8 * stats.SampleInterval.Seconds())
			if withSeries {
				o.Series = append(o.Series, p)
			}
			if i == 0 {
				o.Unique, o.Down, o.Up, o.Active = p.Unique, p.Down, p.Up, p.Unique*3
			}
		}
		o.Top, _ = d.hostsLocked(tag, "", 5, true)
		snap.Outbounds = append(snap.Outbounds, o)
	}
	x := float64(now.Unix()) / 30
	snap.System = stats.System{CPU: math.Round(8 + 6*math.Sin(x)), MemPct: math.Round(41 + 3*math.Sin(x/3)), MemMB: 991}
	processCPU := math.Round((2.4+math.Sin(x))*10) / 10
	snap.System.Process = &stats.ProcessUsage{CPU: &processCPU, RSSBytes: uint64(38+2*math.Sin(x/3)) << 20}
	return snap
}

// Hosts generates filtered per-host traffic for the selected demo outbound.
func (d *Demo) Hosts(tag, query string, limit int) ([]stats.Host, int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.hostsLocked(tag, query, limit, false)
}

// hostsLocked filters and ranks synthetic hosts, returning the match count before limiting.
// The caller holds d.mu while configuration-derived host names are read.
func (d *Demo) hostsLocked(tag, query string, limit int, byRequests bool) ([]stats.Host, int) {
	names := d.demoHosts(tag)
	now := time.Now().UnixMilli()
	var out []stats.Host
	for i, n := range names {
		if query != "" && !strings.Contains(n, strings.ToLower(query)) {
			continue
		}
		k := seed(n)
		out = append(out, stats.Host{
			Host: n, Down: int64(k * 4e9 / float64(i+1)), Up: int64(k * 6e7 / float64(i+1)),
			Requests: int64(k*900) + 3, LastSeen: now - int64(k*36e5*float64(i)),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if byRequests {
			return out[i].Requests > out[j].Requests
		}
		return out[i].Down > out[j].Down
	})
	total := len(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, total
}

// demoGeo is a synthetic address table; the demo never downloads databases.
var demoGeo = map[string]string{"77.88.0.0/16": "RU", "8.8.8.0/24": "US", "1.1.1.0/24": "AU", "185.199.108.0/22": "NL", "2a02:6b8::/32": "RU"}

// demoCategories labels the same synthetic ranges for category databases.
var demoCategories = map[string]string{"77.88.0.0/16": "RU-WHITELIST", "8.8.8.0/24": "GOOGLE", "1.1.1.0/24": "CLOUDFLARE", "185.199.108.0/22": "RU-BLOCKED"}

func demoLabel(table map[string]string, ip netip.Addr) string {
	for cidr, c := range table {
		if netip.MustParsePrefix(cidr).Contains(ip.Unmap()) {
			return c
		}
	}
	return ""
}

func demoKind(db model.GeoIPDatabase) string {
	if db.IsCategory() {
		return geoip.KindCategory
	}
	return geoip.KindCountry
}

// geoPresent reports synthetic availability without requiring a real file or request.
func (d *Demo) geoPresent(db model.GeoIPDatabase) bool {
	return db.File != "" || d.geoFetched[db.ID]
}

// GeoDatabases reports which synthetic data is present and in use.
func (d *Demo) GeoDatabases() []daemon.GeoDatabaseInfo {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := []daemon.GeoDatabaseInfo{}
	for _, db := range d.cfg.GeoIP.Databases {
		present := d.geoPresent(db)
		info := daemon.GeoDatabaseInfo{ID: db.ID, Name: db.DisplayName(), Builtin: db.IsBuiltin(), Kind: demoKind(db), Enabled: db.Enabled, Local: db.File != "", Loaded: db.Enabled && present, Present: present}
		if present {
			info.Built, info.Type, info.Version = d.started.Format("2006-01")+"-01", "Synthetic demo", "demo"
			if !info.Local {
				info.Checked, info.Updated = d.started, d.started
			}
		}
		out = append(out, info)
	}
	return out
}

// UpdateGeo simulates availability on the applied route without using the network or disk.
func (d *Demo) UpdateGeo(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.syncGeoLocked(id)
}

// syncGeoLocked makes only reachable remote databases available; local fixtures need no exit.
func (d *Demo) syncGeoLocked(id string) error {
	databases := d.cfg.GeoIP.Databases
	if id != "" {
		i := slices.IndexFunc(databases, func(db model.GeoIPDatabase) bool { return db.ID == id })
		if i < 0 {
			return fmt.Errorf("unknown database %q", id)
		}
		databases = databases[i : i+1]
	}
	return d.syncGeoRemotesLocked(databases, id != "")
}

// syncGeoRemotesLocked checks the exit once, before marking the first eligible remote available.
func (d *Demo) syncGeoRemotesLocked(databases []model.GeoIPDatabase, includeDisabled bool) error {
	via := d.cfg.GeoIP.DownloadVia
	checkRoute := via != "" && via != model.TargetDirect
	for _, db := range databases {
		if db.File != "" || !includeDisabled && !db.Enabled {
			continue
		}
		if checkRoute {
			if issue := demoGeoDownloadIssue(d.cfg, via); issue != "" {
				return fmt.Errorf("GeoIP download via %q: %s", via, issue)
			}
			checkRoute = false
		}
		if d.geoFetched == nil {
			d.geoFetched = map[string]bool{}
		}
		d.geoFetched[db.ID] = true
	}
	return nil
}

func demoGeoDownloadIssue(cfg *model.Config, via string) string {
	if sub := cfg.SubscriptionByID(via); sub != nil {
		if sub.Disabled {
			return "subscription is disabled"
		}
		if sub.SelectionRequired {
			return "subscription requires selecting a connection"
		}
		active := demoActive(cfg, via)
		if active == "" || active == model.TargetBlock {
			return "subscription has no active exit"
		}
		if issue := demoConnectionIssue(cfg, active); issue != "" {
			return issue
		}
		for i := range cfg.Connections {
			if cfg.Connections[i].ID == active {
				if !cfg.Connections[i].SupportsGeoIPDownload() {
					return "active exit is not a TCP-capable tunnel"
				}
				return ""
			}
		}
		return "subscription has no active exit"
	}
	return demoConnectionIssue(cfg, via)
}

// LookupGeo answers from the synthetic table for every selected database.
func (d *Demo) LookupGeo(ip netip.Addr, id string) (daemon.GeoLookup, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := daemon.GeoLookup{IP: ip.Unmap().String(), Results: []daemon.GeoLookupResult{}}
	for _, db := range d.cfg.GeoIP.Databases {
		if id == "" && !db.Enabled || id != "" && db.ID != id {
			continue
		}
		d.appendGeoLookup(&out, ip, db)
	}
	if id != "" && len(out.Results) == 0 {
		return out, fmt.Errorf("unknown database %q", id)
	}
	return out, nil
}

// appendGeoLookup adds the database's row and updates the summary. The caller holds d.mu.
func (d *Demo) appendGeoLookup(out *daemon.GeoLookup, ip netip.Addr, db model.GeoIPDatabase) {
	r := daemon.GeoLookupResult{ID: db.ID, Name: db.DisplayName(), Enabled: db.Enabled, Kind: demoKind(db)}
	switch {
	case !d.geoPresent(db):
		r.Error = "database not downloaded yet"
	case r.Kind == geoip.KindCategory:
		r.Country = demoLabel(demoCategories, ip)
		if r.Country != "" && !slices.Contains(out.Categories, r.Country) {
			out.Categories = append(out.Categories, r.Country)
		}
	default:
		r.Country = demoLabel(demoGeo, ip)
		if r.Country != "" && out.Country == "" {
			out.Country, out.Database = r.Country, db.ID
		}
	}
	out.Results = append(out.Results, r)
}
