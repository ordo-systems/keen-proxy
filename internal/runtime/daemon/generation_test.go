package daemon

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// pauseDomainContext holds refresh immediately after it reads the applied policy.
type pauseDomainContext struct {
	context.Context
	once    sync.Once
	paused  chan struct{}
	proceed chan struct{}
}

func (c *pauseDomainContext) Done() <-chan struct{} {
	c.once.Do(func() {
		close(c.paused)
		select {
		case <-c.proceed:
		case <-c.Context.Done():
		}
	})
	return c.Context.Done()
}

func TestDomainRefreshDoesNotDialReplacementEngine(t *testing.T) {
	var connects atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			connects.Add(1)
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	d := New(Options{RuleSetDir: t.TempDir()})
	defer d.eng.Close()
	cfg := &model.Config{Groups: []model.Group{{Target: "direct", Entries: []string{"one.test"}}}}
	cfg.Defaults()
	cfg.DNS.Route, cfg.DNS.Connection, cfg.DNS.Failure = "connection", "vpn", "strict"
	cfg.DNS.Upstreams = []string{"tls://192.0.2.1"}
	d.cfg = cfg
	d.live.Store(cfg)
	startCore := func(port string) {
		t.Helper()
		if changed, err := d.eng.Apply([]byte(fmt.Sprintf(`{"outbounds":[{"type":"http","tag":"vpn","server":"127.0.0.1","server_port":%s}]}`, port))); err != nil || !changed {
			t.Fatalf("apply core: changed=%v err=%v", changed, err)
		}
	}
	_, port, err := net.SplitHostPort(proxy.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	oldPort := "1"
	if port == oldPort {
		oldPort = "2"
	}
	startCore(oldPort)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pause := &pauseDomainContext{Context: ctx, paused: make(chan struct{}), proceed: make(chan struct{})}
	result := make(chan error, 1)
	go func() {
		_, err := d.RefreshDomains(pause, []string{"one.test"}, true)
		result <- err
	}()
	select {
	case <-pause.paused:
	case <-ctx.Done():
		t.Fatal("refresh did not reach admission")
	}
	// A core-only restart does not cancel the configuration refresh lifetime.
	startCore(port)
	close(pause.proceed)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if got := connects.Load(); got != 0 {
		t.Fatalf("stale refresh sent %d CONNECT request(s) through the replacement core", got)
	}
	// The same policy admitted after the restart must still reach the selected
	// proxy. This proxy deliberately declines CONNECT rather than serving DNS.
	if _, err := d.RefreshDomains(ctx, []string{"one.test"}, false); err != nil {
		t.Fatal(err)
	}
	if got := connects.Load(); got != 1 {
		t.Fatalf("fresh refresh sent %d CONNECT requests, want 1", got)
	}
}

func TestApplyGenerationCancelsDomainResolution(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	received := make(chan struct{})
	go func() { buf := make([]byte, 1024); pc.ReadFrom(buf); close(received) }()
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{}
	cfg.Defaults()
	cfg.DNS.Upstreams = []string{"udp://" + pc.LocalAddr().String()}
	cfg.DNS.Fallback = ""
	cfg.Groups = []model.Group{{Target: "direct", Entries: []string{"one.test"}}}
	d.live.Store(cfg)
	done := make(chan error, 1)
	go func() { _, err := d.RefreshDomains(context.Background(), []string{"one.test"}, false); done <- err }()
	<-received
	d.resetDomainGeneration()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("stale resolution succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("old DNS policy kept running")
	}
}
