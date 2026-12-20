package daemon

import (
	"context"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
)

func TestRecordDNSBlockNormalizesHostInRoutesJournal(t *testing.T) {
	d := &Daemon{
		journals: journal.NewSet(""),
	}

	// Exercise the real dnsfront OnBlock callback path to confirm DNS matching
	// and reply generation stay intact while the routes journal normalizes Host.
	srv := dnsfront.New(dnsfront.Config{
		Blocked: func(name string) bool {
			return strings.EqualFold(strings.TrimSuffix(name, "."), "ads.example.com") ||
				strings.Contains(name, "bad_host")
		},
		OnBlock: d.recordDNSBlock,
	})
	defer srv.CloseIdle()

	for _, tc := range []struct {
		qname    string
		wantHost string
	}{
		{qname: "ADS.Example.COM.", wantHost: "ads.example.com"},
		{qname: "bad_host.example.", wantHost: stats.InvalidHost},
	} {
		req := new(dns.Msg)
		req.SetQuestion(tc.qname, dns.TypeA)
		resp := srv.Resolve(context.Background(), req)
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("Resolve(%q) reply = rcode %d answers %d, want blocked A answer", tc.qname, resp.Rcode, len(resp.Answer))
		}
		if resp.Question[0].Name != tc.qname {
			t.Fatalf("Resolve(%q) question name = %q, want unchanged", tc.qname, resp.Question[0].Name)
		}
	}

	// Also exercise direct callback inputs that cannot be represented as normal DNS wire names.
	d.recordDNSBlock("Tracker.EXAMPLE.org.", "192.168.1.10:53000", "filter")
	d.recordDNSBlock("bad host\r\n", "192.168.1.10:53001", "filter")
	d.recordDNSBlock(strings.Repeat("a", 300)+".example", "192.168.1.10:53002", "filter")

	if got := d.DNSInfo().Blocked; got != 5 {
		t.Fatalf("DNSInfo().Blocked = %d, want 5", got)
	}

	entries := d.journals[journal.Routes].Find(journal.Query{Limit: 10}, nil).Entries
	if len(entries) != 5 {
		t.Fatalf("routes journal has %d entries, want 5", len(entries))
	}
	// Find returns newest-first.
	wantHosts := []string{
		stats.InvalidHost,
		stats.InvalidHost,
		"tracker.example.org",
		stats.InvalidHost,
		"ads.example.com",
	}
	for i, want := range wantHosts {
		if entries[i].Host != want {
			t.Errorf("entry[%d].Host = %q, want %q", i, entries[i].Host, want)
		}
		if entries[i].Network != "dns" || entries[i].Outbound != "block" {
			t.Errorf("entry[%d] = %+v, want Network=dns Outbound=block", i, entries[i])
		}
	}
}
