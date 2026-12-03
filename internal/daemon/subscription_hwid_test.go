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

	cfgPath := filepath.Join(savedConfigDir(t), "config.yaml")
	path := cfgPath + ".installation-secret"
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
	if err != nil || info.Mode().Perm() != 0o600 || info.Size() != 32 {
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
	if _, _, err := New(options).FetchSubscription(t.Context(), feed.URL, true); err == nil ||
		err.Error() != "installation secret file must contain exactly 32 bytes" || received != "not contacted" {
		t.Fatalf("malformed secret did not produce a safe size error without fetching: %v", err)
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

	d := New(Options{ConfigPath: filepath.Join(savedConfigDir(t), "config.yaml")})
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

func TestInstallationSecretRejectsUnsafeStorage(t *testing.T) {
	for _, tc := range []struct{ kind, want string }{
		{"symlink", "installation secret file must not be a symbolic link"},
		{"insecure mode", "installation secret file permissions must be 0600"},
		{"writable directory", "installation secret directory is not private for writes"},
		{"missing directory", "could not open installation secret directory"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			dir := savedConfigDir(t)
			config := filepath.Join(dir, "config.yaml")
			path := config + ".installation-secret"
			switch tc.kind {
			case "symlink":
				target := filepath.Join(dir, "target")
				if err := os.WriteFile(target, make([]byte, 32), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			case "insecure mode":
				if err := os.WriteFile(path, make([]byte, 32), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0o644); err != nil {
					t.Fatal(err)
				}
			case "writable directory":
				if err := os.Chmod(dir, 0o770); err != nil {
					t.Fatal(err)
				}
			case "missing directory":
				config = filepath.Join(dir, "missing", "config.yaml")
			}
			if _, err := New(Options{ConfigPath: config}).loadInstallationSecret(); err == nil || err.Error() != tc.want {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestInstallationSecretConcurrentFirstUse(t *testing.T) {
	opt := Options{ConfigPath: filepath.Join(savedConfigDir(t), "config.yaml")}
	first, second := New(opt), New(opt)
	start := make(chan struct{})
	type result struct {
		secret string
		err    error
	}
	results := make(chan result, 2)
	for _, d := range []*Daemon{first, second} {
		go func() {
			<-start
			s, err := d.loadInstallationSecret()
			results <- result{s, err}
		}()
	}
	close(start)
	a, b := <-results, <-results
	if a.err != nil || b.err != nil {
		t.Fatalf("concurrent secret initialization failed: %v, %v", a.err, b.err)
	}
	persisted, err := New(opt).loadInstallationSecret()
	if err != nil || len(a.secret) != 32 || a.secret != b.secret || a.secret != persisted {
		t.Fatal("concurrent first use did not agree on the persisted secret")
	}
}
