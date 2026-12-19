package daemon

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

func TestProtectedDNSReusesListenerUntilPolicyChanges(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	d.mu.Lock()
	defer d.mu.Unlock()
	defer d.closeDNSLocked()
	d.dnsAdmission.Resume()

	client := &dns.Client{Net: "tcp", Timeout: time.Second}
	reconcile := func(cfg *model.Config) {
		t.Helper()
		d.cfg = cfg
		if err := d.reconcileProtectedDNSLocked(cfg, 0, netfilter.Plan{}, false, false, startupTiming{}); err != nil {
			t.Fatal(err)
		}
		if d.dns == nil {
			t.Fatal("reconciliation left DNS without a listener")
		}
	}
	checkCanary := func(conn *dns.Conn, step string, want int) {
		t.Helper()
		req := new(dns.Msg).SetQuestion("use-application-dns.net.", dns.TypeAAAA)
		resp, _, err := client.ExchangeWithConnContext(t.Context(), req, conn)
		if err != nil || resp.Rcode != want || len(resp.Answer) != 0 {
			t.Fatalf("%s: want an empty %s response, got %v (%v)", step, dns.RcodeToString[want], resp, err)
		}
	}

	cfg := &model.Config{DNS: model.DNS{Listen: "127.0.0.1:0", FirefoxCanary: true}}
	reconcile(cfg) // There is no old listener or policy to compare on startup.
	first, err := client.Dial(d.dns.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	checkCanary(first, "fresh listener", dns.RcodeNameError)

	firewallOnly := *cfg
	firewallOnly.DNS.BypassSources = []string{"192.0.2.9"}
	reconcile(&firewallOnly)
	checkCanary(first, "existing stream after firewall-only change", dns.RcodeNameError)
	first.Close()

	changed := firewallOnly
	changed.DNS.FirefoxCanary = false
	reconcile(&changed)
	current, err := client.Dial(d.dns.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer current.Close()
	checkCanary(current, "updated listener policy", dns.RcodeSuccess)
}

func TestProtectedDNSClosesBothTransportsWithoutFakeIPIngress(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	d.mu.Lock()
	defer d.mu.Unlock()
	defer d.closeDNSLocked()
	cfg := &model.Config{DNS: model.DNS{Listen: "127.0.0.1:0"}}
	d.cfg = cfg
	if err := d.startDNS(0); err != nil {
		t.Fatal(err)
	}
	addr := d.dns.Addr()
	if err := d.reconcileProtectedDNSLocked(cfg, 0, netfilter.Plan{FakeIP: true}, false, false, startupTiming{}); err != nil {
		t.Fatal(err)
	}
	if d.dns != nil {
		t.Error("FakeIP without eligible ingress left a DNS listener installed")
	}
	packet, err := net.ListenPacket("udp4", addr)
	if err != nil {
		t.Errorf("FakeIP without eligible ingress did not release UDP: %v", err)
	} else {
		defer packet.Close()
	}
	stream, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Errorf("FakeIP without eligible ingress did not release TCP: %v", err)
	} else {
		defer stream.Close()
	}
}
