package devices

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseDHCPNames(t *testing.T) {
	leases := ParseDHCPNames(strings.NewReader(`lease:
 ip: 192.0.2.10
 mac: AA:BB:CC:DD:EE:01
 expires: 120
 hostname: laptop
lease:
 ip: 192.0.2.11
 mac: aa:bb:cc:dd:ee:02
 expires: 0
 hostname: expired
lease:
 ip: nonsense
 mac: aa:bb:cc:dd:ee:03
 hostname: invalid
lease:
 ip: 192.0.2.12
 mac: aa:bb:cc:dd:ee:04
 hostname: *
`))
	require.Len(t, leases, 1, "leases = %+v", leases)
	require.Equal(t, "aa:bb:cc:dd:ee:01", leases[0].MAC)
	require.Equal(t, "laptop", leases[0].Hostname)
	require.Equal(t, "192.0.2.10", leases[0].IP.String())
}

func TestNameValidationAndCancellation(t *testing.T) {
	for _, name := range []string{"", "*", "bad name", "bad\x00name", "\x00bad", strings.Repeat("a", 254)} {
		assert.Empty(t, cleanName(name), "accepted %q", name)
	}
	require.Equal(t, "printer.local", cleanName(" printer.local. "), "normalization")
	maxName := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	require.Equal(t, maxName, cleanName(maxName), "valid maximum-length hostname rejected")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := NameResolver{Leases: func(context.Context) []LeaseName { require.FailNow(t, "canceled source called"); return nil }}
	require.Empty(t, r.Lookup(ctx, nil), "unexpected canceled results")
	require.Empty(t, orderedMACs(nil), "empty neighbors")
	require.Empty(t, LocalNames(ctx, nil), "canceled local lookup")
	require.Empty(t, NewNameLookup(nil)(ctx, nil), "canceled background lookup")
	_, err := localPTR(ctx, netip.MustParseAddr("192.0.2.10"))
	require.Error(t, err, "canceled PTR unexpectedly succeeded")
	require.Empty(t, ParseDHCPNames(strings.NewReader("prompt\nlease:\n ip: 192.0.2.10\n mac: invalid\n hostname: laptop\n")))
}

func TestNameResolverResumesAfterCanceledBatch(t *testing.T) {
	neighbors := map[string]netip.Addr{"a": netip.MustParseAddr("192.0.2.10"), "b": netip.MustParseAddr("192.0.2.11"), "c": netip.MustParseAddr("192.0.2.12")}
	next := 0
	source := NameResolver{Leases: func(context.Context) []LeaseName { return nil }, Next: &next}
	visited := map[netip.Addr]bool{}
	for range len(neighbors) {
		ctx, cancel := context.WithCancel(context.Background())
		source.Reverse = func(_ context.Context, ip netip.Addr) (string, error) {
			visited[ip] = true
			cancel()
			return "", context.Canceled
		}
		source.Lookup(ctx, neighbors)
		cancel()
	}
	require.Len(t, visited, len(neighbors), "starved clients: visited=%v", visited)
	require.Empty(t, source.Lookup(context.Background(), nil))
}

func TestKeeneticCommandUsesFixedReadOnlyArguments(t *testing.T) {
	started := time.Now()
	output := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		require.Equal(t, "ndmc", name, "unexpected command: %s %v", name, args)
		require.Equal(t, []string{"-c", "show ip dhcp bindings"}, args, "unexpected command: %s %v", name, args)
		deadline, ok := ctx.Deadline()
		require.True(t, ok, "missing CLI deadline")
		require.False(t, deadline.Before(started.Add(2*time.Second)), "missing CLI deadline")
		require.LessOrEqual(t, time.Until(deadline), 2*time.Second, "missing CLI deadline")
		return []byte("lease:\n ip: 192.0.2.10\n mac: aa:bb:cc:dd:ee:01\n hostname: laptop\n"), nil
	}
	got := readKeeneticLeases(context.Background(), output)
	require.Len(t, got, 1, "leases=%v", got)
	require.Equal(t, "laptop", got[0].Hostname, "leases=%v", got)
	unavailable := func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("CLI unavailable") }
	require.Empty(t, readKeeneticLeases(context.Background(), unavailable))
}

func TestLocalReverseDNSDoesNotRequestRecursion(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		assert.False(t, req.RecursionDesired, "local lookup requested upstream recursion")
		if req.Question[0].Name == "12.2.0.192.in-addr.arpa." {
			return
		}
		reply := new(dns.Msg)
		reply.SetReply(req)
		if req.Question[0].Name == "10.2.0.192.in-addr.arpa." {
			reply.Answer = []dns.RR{&dns.PTR{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypePTR, Class: dns.ClassINET}, Ptr: "printer.local."}}
		}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	name, err := reverseDNS(context.Background(), netip.MustParseAddr("192.0.2.10"), conn.LocalAddr().String())
	require.NoError(t, err)
	require.Equal(t, "printer.local.", name)
	name, err = reverseDNS(context.Background(), netip.MustParseAddr("192.0.2.11"), conn.LocalAddr().String())
	require.NoError(t, err)
	require.Empty(t, name)
	_, err = reverseDNS(context.Background(), netip.Addr{}, conn.LocalAddr().String())
	require.Error(t, err, "invalid address accepted")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	started := time.Now()
	_, err = reverseDNS(ctx, netip.MustParseAddr("192.0.2.12"), conn.LocalAddr().String())
	require.Error(t, err, "silent DNS server unexpectedly answered")
	require.Less(t, time.Since(started), 800*time.Millisecond, "individual DNS timeout was not bounded")
}

func TestPlatformGatePreservesLocalPTR(t *testing.T) {
	const mac = "02:00:00:00:00:01"
	ip := netip.MustParseAddr("192.0.2.2")
	enabled := false
	calls := 0
	r := NameResolver{
		CanReadLeases: func() bool { return enabled },
		Leases: func(context.Context) []LeaseName {
			calls++
			return []LeaseName{{MAC: mac, IP: ip, Hostname: "lease"}}
		},
		Reverse: func(context.Context, netip.Addr) (string, error) { return "printer.local", nil },
	}
	neighbors := map[string]netip.Addr{mac: ip}
	got := r.Lookup(t.Context(), neighbors)[mac]
	require.Equal(t, "printer.local", got.Hostname)
	require.Equal(t, 0, calls)
	enabled = true
	got = r.Lookup(t.Context(), neighbors)[mac]
	require.Equal(t, "lease", got.Hostname)
	require.Equal(t, 1, calls)
}

func TestNameLookupMatchesIdentityAndFallsBack(t *testing.T) {
	neighbors := map[string]netip.Addr{"aa:bb:cc:dd:ee:01": netip.MustParseAddr("192.0.2.10"), "aa:bb:cc:dd:ee:02": netip.MustParseAddr("192.0.2.11")}
	lookups := 0
	source := NameResolver{
		Leases: func(context.Context) []LeaseName {
			return []LeaseName{{MAC: "aa:bb:cc:dd:ee:01", IP: neighbors["aa:bb:cc:dd:ee:01"], Hostname: "laptop"}, {MAC: "aa:bb:cc:dd:ee:02", IP: netip.MustParseAddr("192.0.2.99"), Hostname: "old-ip"}}
		},
		Reverse: func(_ context.Context, ip netip.Addr) (string, error) { lookups++; return "printer.local.", nil },
	}
	got := source.Lookup(context.Background(), neighbors)
	require.Equal(t, 1, lookups, "names=%+v", got)
	require.Equal(t, "laptop", got["aa:bb:cc:dd:ee:01"].Hostname, "names=%+v", got)
	require.Equal(t, "dhcp", got["aa:bb:cc:dd:ee:01"].Source, "names=%+v", got)
	require.Equal(t, "printer.local", got["aa:bb:cc:dd:ee:02"].Hostname, "names=%+v", got)
	require.Equal(t, "dns", got["aa:bb:cc:dd:ee:02"].Source, "names=%+v", got)
	source.Reverse = func(context.Context, netip.Addr) (string, error) { return "", errors.New("unavailable") }
	require.Len(t, source.Lookup(context.Background(), neighbors), 1, "DNS failure must not discard DHCP names")
}
