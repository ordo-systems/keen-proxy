package daemon

import (
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestSubscriptionHWIDSurvivesRestart(t *testing.T) {
	var received string
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Get("X-Hwid")
		_, _ = w.Write([]byte(linkA))
	}))
	defer feed.Close()

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	path := cfgPath + ".hwid"
	options := Options{ConfigPath: cfgPath}
	d := New(options)
	fetch := func(d *Daemon, sendHWID bool) {
		t.Helper()
		if _, _, err := d.FetchSubscription(t.Context(), feed.URL, sendHWID); err != nil {
			t.Fatal(err)
		}
	}
	fetch(d, false)
	if received != "" {
		t.Fatal("ordinary download sent the installation ID")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("ordinary download created an identity file: %v", err)
	}
	fetch(d, true)
	first := received
	if raw, err := hex.DecodeString(first); err != nil || len(raw) != 16 {
		t.Fatal("opted-in download did not send a valid 128-bit identity")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("identity file not private: %v, %v", info, err)
	}

	restarted := New(options)
	cfg := stageConfig()
	cfg.Subscriptions[0].URL, cfg.Subscriptions[0].SendHWID = feed.URL, true
	restarted.cfg, _ = stageRefreshedConfig(cfg, "feed", parseServers(t, linkA))
	if err := restarted.RefreshSubscription(t.Context(), "feed"); err != nil {
		t.Fatal(err)
	}
	if received != first {
		t.Fatal("refresh after restart did not reuse the preview identity")
	}

	if err := os.WriteFile(path, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	received = "not contacted"
	if err := restarted.RefreshSubscription(t.Context(), "feed"); err == nil || received != "not contacted" {
		t.Fatal("refresh must not silently replace or omit a malformed installation ID")
	}
}

func TestSubscriptionHWIDChangeRejectsStaleRefresh(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		_, _ = w.Write([]byte(linkB))
	}))
	defer feed.Close()
	defer unblock()

	d := New(Options{ConfigPath: filepath.Join(t.TempDir(), "config.yaml")})
	cfg := stageConfig()
	cfg.Subscriptions[0].URL = feed.URL
	d.cfg, _ = stageRefreshedConfig(cfg, "feed", parseServers(t, linkA))
	originalMember := d.cfg.ActiveSubscriptionMembers("feed")[0]
	result := make(chan error, 1)
	go func() { result <- d.RefreshSubscription(t.Context(), "feed") }()
	select {
	case <-started:
	case err := <-result:
		t.Fatalf("refresh never reached provider: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("refresh never reached provider")
	}

	d.mu.Lock()
	next := d.cfg.Clone()
	next.Subscriptions[0].SendHWID = true
	prepareSubscriptionChanges(d.cfg, next)
	d.syncSubscriptionSourcesLocked(d.cfg, next)
	d.cfg = next
	d.mu.Unlock()
	unblock()

	if err := <-result; !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("refresh under the old identity policy was not discarded: %v", err)
	}
	members := d.cfg.ActiveSubscriptionMembers("feed")
	if len(members) != 1 || members[0] != originalMember {
		t.Fatal("changing the identity policy replaced the active server")
	}
}
