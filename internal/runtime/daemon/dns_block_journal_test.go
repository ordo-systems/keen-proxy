package daemon

import (
	"context"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
		require.Equal(t, dns.RcodeSuccess, resp.Rcode, "Resolve(%q) reply rcode", tc.qname)
		require.Len(t, resp.Answer, 1, "Resolve(%q) reply answers", tc.qname)
		require.Equal(t, tc.qname, resp.Question[0].Name, "Resolve(%q) question name", tc.qname)
	}

	// Also exercise direct callback inputs that cannot be represented as normal DNS wire names.
	d.recordDNSBlock("Tracker.EXAMPLE.org.", "192.168.1.10:53000", "filter")
	d.recordDNSBlock("bad host\r\n", "192.168.1.10:53001", "filter")
	d.recordDNSBlock(strings.Repeat("a", 300)+".example", "192.168.1.10:53002", "filter")

	require.Equal(t, uint64(5), d.DNSInfo().Blocked, "DNSInfo().Blocked")

	entries := d.journals[journal.Routes].Find(journal.Query{Limit: 10}, nil).Entries
	require.Len(t, entries, 5, "routes journal entries")
	// Find returns newest-first.
	wantHosts := []string{
		stats.InvalidHost,
		stats.InvalidHost,
		"tracker.example.org",
		stats.InvalidHost,
		"ads.example.com",
	}
	for i, want := range wantHosts {
		assert.Equal(t, want, entries[i].Host, "entry[%d].Host", i)
		assert.Equal(t, "dns", entries[i].Network, "entry[%d].Network", i)
		assert.Equal(t, "block", entries[i].Outbound, "entry[%d].Outbound", i)
	}
}
