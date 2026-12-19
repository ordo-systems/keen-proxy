package daemon

import (
	"reflect"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func dnsDiagnosticRecord(name string, ips ...string) domaincache.Record {
	r := domaincache.Record{Name: name}
	for _, ip := range ips {
		r.Addresses = append(r.Addresses, domaincache.Address{IP: ip})
	}
	return r
}

func TestDNSRouteNoteDiagnosticsRegression(t *testing.T) {
	const ip, other = "203.0.113.1", "203.0.113.2"
	cfg := &model.Config{OpenWrtScope: &model.OpenWrtScope{Group: "scope"}, Groups: []model.Group{
		{Name: "selected", Target: "direct", Entries: []string{"route.test"}},
		{Name: "second", Target: "vpn", Entries: []string{"second.test", "a.route.test"}},
		{Name: "scope", Target: "vpn", Entries: []string{"scope.test"}},
		{Name: "off", Target: "vpn", Disabled: true, Entries: []string{"off.test"}},
		{Name: "blocked", Target: "block", Entries: []string{"blocked.test"}},
	}}
	records := []domaincache.Record{
		dnsDiagnosticRecord("z.route.test", ip),
		dnsDiagnosticRecord("m.route.test", ip),
		dnsDiagnosticRecord("a.route.test", "203.0.113.8", ip, ip),
		dnsDiagnosticRecord("a.route.test", ip),
		dnsDiagnosticRecord("c.route.test", ip),
		dnsDiagnosticRecord("b.route.test", other),
		dnsDiagnosticRecord("q.route.test", ip),
		dnsDiagnosticRecord("second.test", ip),
		dnsDiagnosticRecord("scope.test", other),
		dnsDiagnosticRecord("off.test", other),
		dnsDiagnosticRecord("blocked.test", other),
		dnsDiagnosticRecord("notroute.test", ip),
	}
	selected := compile.DomainTag(cfg.Groups[0])
	second := compile.DomainTag(cfg.Groups[1])
	ignored := compile.DomainTag(cfg.Groups[2]) + "," + compile.DomainTag(cfg.Groups[3]) + "," + compile.DomainTag(cfg.Groups[4])
	const ambiguity = " · ambiguous IP, using group order"
	for _, tt := range []struct {
		name, raw, ip, want string
		cfg                 *model.Config
	}{
		{"missing configuration", selected, ip, "", nil},
		{"not a DNS rule", "direct", ip, "", cfg},
		{"unknown DNS rule still reports ambiguity", "dns-unknown", ip, " · DNS: " + ambiguity, cfg},
		{"embedded tag sorts and limits unique names", "rule [" + selected + "]", ip, " · DNS: a.route.test, c.route.test, m.route.test, q.route.test, …" + ambiguity, cfg},
		{"exact address and nonambiguous result", selected, other, " · DNS: b.route.test", cfg},
		{"other tag has distinct names", second, ip, " · DNS: a.route.test, second.test" + ambiguity, cfg},
		{"ignored group tags", ignored, other, " · DNS: ", cfg},
		{"no matching address", selected, "203.0.113.3", " · DNS: ", cfg},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := dnsRouteNote(tt.cfg, records, tt.raw, tt.ip); got != tt.want {
				t.Fatalf("journal note = %q, want %q", got, tt.want)
			}
		})
	}
	t.Run("deduplicates across tags without truncating four unique names", func(t *testing.T) {
		four := []domaincache.Record{
			dnsDiagnosticRecord("q.route.test", ip),
			dnsDiagnosticRecord("a.route.test", ip),
			dnsDiagnosticRecord("second.test", ip),
			dnsDiagnosticRecord("c.route.test", ip),
		}
		const want = " · DNS: a.route.test, c.route.test, q.route.test, second.test" + ambiguity
		if got := dnsRouteNote(cfg, four, selected+","+second, ip); got != want {
			t.Fatalf("journal note = %q, want %q", got, want)
		}
	})
	t.Run("distinct rule sets with one display label", func(t *testing.T) {
		cfg, err := model.Parse([]byte(`
groups:
  - {name: same, target: direct, entries: [route.test]}
  - {name: same, target: direct, entries: [a.route.test]}
`))
		if err != nil {
			t.Fatal(err)
		}
		records := []domaincache.Record{dnsDiagnosticRecord("a.route.test", ip)}
		raw := compile.DomainTag(cfg.Groups[0])
		const want = " · DNS: a.route.test"
		if got := dnsRouteNote(cfg, records, raw, ip); got != want {
			t.Fatalf("journal note = %q, want %q", got, want)
		}
	})
}

func TestDNSDomainConflictDiagnosticsRegression(t *testing.T) {
	const shared, solo, duplicate, excluded = "203.0.113.4", "203.0.113.5", "203.0.113.6", "203.0.113.7"
	replica := model.Group{Name: "replica", Target: "direct", Entries: []string{"duplicate.test"}}
	cfg := &model.Config{OpenWrtScope: &model.OpenWrtScope{Group: "scope"}, Groups: []model.Group{
		{Name: "zeta", Target: "direct", Entries: []string{"alpha.test", "beta.test", "ordinary.test"}},
		{Name: "alpha", Target: "vpn", Entries: []string{"alpha.test"}},
		replica,
		replica,
		{Name: "scope", Target: "vpn", Entries: []string{"ignored.test"}},
		{Name: "disabled", Target: "vpn", Disabled: true, Entries: []string{"ignored.test"}},
		{Name: "geo", Target: "vpn", Countries: []string{"US"}, Entries: []string{"ignored.test"}},
		{Name: "udp", Target: "vpn", UDPPorts: []string{"53"}, Entries: []string{"ignored.test"}},
		{Name: "blocked", Target: "block", Entries: []string{"ignored.test"}},
	}}
	records := []domaincache.Record{
		dnsDiagnosticRecord("z.beta.test", shared, shared, solo),
		dnsDiagnosticRecord("a.alpha.test", shared),
		dnsDiagnosticRecord("z.beta.test", shared),
		dnsDiagnosticRecord("ordinary.test", excluded),
		dnsDiagnosticRecord("ignored.test", excluded),
		dnsDiagnosticRecord("duplicate.test", duplicate),
		dnsDiagnosticRecord("notalpha.test", shared),
	}
	want := map[string][]string{shared: {"zeta · z.beta.test", "zeta · a.alpha.test", "alpha · a.alpha.test"}}
	if got := domainConflicts(nil, records); !reflect.DeepEqual(got, map[string][]string{}) {
		t.Fatalf("missing configuration conflicts = %#v, want an empty map", got)
	}
	got := domainConflicts(cfg, records)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts = %v, want %v", got, want)
	}
	got[shared][0] = "changed by caller"
	delete(got, shared)
	if got := domainConflicts(cfg, records); !reflect.DeepEqual(got, want) {
		t.Fatalf("caller changes affected later conflicts: %v, want %v", got, want)
	}

	// Distinct tags may produce the same diagnostic label; still emit it once.
	sameLabel := &model.Config{Groups: []model.Group{
		{Name: "same", Target: "direct", Entries: []string{"alpha.test"}},
		{Name: "same", Target: "vpn", Entries: []string{"alpha.test"}},
	}}
	want = map[string][]string{shared: {"same · a.alpha.test"}}
	if got := domainConflicts(sameLabel, records); !reflect.DeepEqual(got, want) {
		t.Fatalf("same-label conflicts = %v, want %v", got, want)
	}
}
