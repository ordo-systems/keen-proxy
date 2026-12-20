package daemon

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
)

func TestDomainSchedulerUrgentWriteRespectsRetryFloor(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sets")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		const name, oldIP, newIP = "floor.test", "203.0.113.1", "203.0.113.2"
		d := New(Options{RuleSetDir: dir})
		cfg := &model.Config{Groups: []model.Group{{Name: "floor", Target: "direct", Entries: []string{name}}}}
		d.live.Store(cfg)
		d.cfg = cfg
		for range cap(d.domainSlots) {
			d.domainSlots <- struct{}{}
		}
		d.domains.Observe(name, dnsAnswer(name+".", 300, oldIP), "observed")

		ctx, cancel := context.WithCancel(t.Context())
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			d.runDomains(ctx)
		}()
		defer func() { cancel(); <-stopped }()
		synctest.Wait()
		file := filepath.Join(dir, compile.DomainTag(cfg.Groups[0])+".json")
		ruleSet := func() string {
			t.Helper()
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			return string(raw)
		}
		if got := ruleSet(); !strings.Contains(got, oldIP) {
			t.Fatalf("initial write missed %s: %s", oldIP, got)
		}
		parked := dir + ".parked"
		if err := os.Rename(dir, parked); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir, nil, 0o600); err != nil {
			t.Fatal(err)
		}

		// An expiry inside the ordinary coalescing interval may force an
		// immediate attempt, even with no resolver slot available.
		time.Sleep(50 * time.Millisecond)
		d.domains.Observe(name, dnsAnswer(name+".", 300, newIP), "observed")
		d.requestDomainPublication(time.Now().Add(25 * time.Millisecond))
		synctest.Wait()
		if got := d.Domains().Error; got == "" {
			t.Fatal("urgent deadline did not trigger an immediate write attempt")
		}
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(parked, dir); err != nil {
			t.Fatal(err)
		}

		// The same kind of urgent request must not bypass a failed-write floor.
		d.requestDomainPublication(time.Now().Add(25 * time.Millisecond))
		synctest.Wait()
		time.Sleep(124 * time.Millisecond)
		synctest.Wait()
		if got := ruleSet(); strings.Contains(got, newIP) {
			t.Fatalf("urgent request retried before the 125 ms failed-write floor: %s", got)
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if got := ruleSet(); !strings.Contains(got, newIP) {
			t.Fatalf("retry at the failed-write floor missed %s: %s", newIP, got)
		}
		if got := d.Domains().Error; got != "" {
			t.Fatalf("successful retry did not clear the write error: %s", got)
		}
	})
}

func TestDomainSchedulerReissuesCanceledLookupInNewGeneration(t *testing.T) {
	const name = "turnover.test"
	listen := func() net.PacketConn {
		t.Helper()
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	awaitQuery := func(upstream string, conn net.PacketConn) {
		t.Helper()
		if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var wire [512]byte
		n, _, err := conn.ReadFrom(wire[:])
		if err != nil {
			t.Fatalf("%s upstream did not receive a lookup for %s: %v", upstream, name, err)
		}
		var q dns.Msg
		if err := q.Unpack(wire[:n]); err != nil {
			t.Fatal(err)
		}
		if len(q.Question) != 1 || q.Question[0].Name != name+"." || q.Question[0].Qtype != dns.TypeA {
			t.Fatalf("unexpected scheduler query: %+v", q.Question)
		}
	}
	d := New(Options{RuleSetDir: t.TempDir()})
	install := func(conn net.PacketConn) {
		cfg := &model.Config{Groups: []model.Group{{Name: "turnover", Target: "direct", Entries: []string{name}}}}
		cfg.DNS.Upstreams = []string{"udp://" + conn.LocalAddr().String()}
		d.mu.Lock()
		d.cfg = cfg
		d.live.Store(cfg)
		d.resetDomainGeneration()
		d.mu.Unlock()
		d.wakeDomains()
	}
	old, current := listen(), listen()
	install(old)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		d.runDomains(ctx)
	}()
	t.Cleanup(func() {
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			t.Error("scheduler failed to stop")
		}
	})

	// Do not reply: the new generation must cancel and free the old same-name
	// attempt, then query its own upstream without waiting for a wire timeout.
	awaitQuery("old", old)
	install(current)
	awaitQuery("current", current)
	cancel()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not stop with a DNS query pending")
	}
	if got := d.Domains().Records; len(got) != 0 {
		t.Fatalf("canceled lookups stored cache records: %+v", got)
	}
	if got := len(d.domainSlots); got != 0 {
		t.Fatalf("scheduler shutdown leaked %d resolver slots", got)
	}
	res, ok := d.domains.Reserve(name, false)
	if !ok {
		t.Fatal("scheduler shutdown leaked the name reservation")
	}
	d.domains.Release(res)
}
