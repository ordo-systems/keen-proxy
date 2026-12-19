package daemon

import (
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription/members"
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
		if _, _, err := d.FetchSubscription(t.Context(), feed.URL, sendHWID, "", subscription.AllowLocalLiteral); err != nil {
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
	restarted.cfg, _ = members.Refresh(cfg, "feed", parseServers(t, linkA))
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
	if _, _, err := New(options).FetchSubscription(t.Context(), feed.URL, true, "", subscription.AllowLocalLiteral); err == nil ||
		err.Error() != "installation secret file must contain exactly 32 bytes" || received != "not contacted" {
		t.Fatalf("malformed secret did not produce a safe size error without fetching: %v", err)
	}
}

func TestSubscriptionHWIDRevocationCancelsRefresh(t *testing.T) {
	holdMemoryLimit(t)
	requests := make(chan bool, 1)
	canceled, release := make(chan struct{}), make(chan struct{})
	var served atomic.Bool
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Header.Get("X-Hwid") != ""
		if served.Swap(true) {
			_, _ = w.Write([]byte(linkA))
			return
		}
		select {
		case <-r.Context().Done():
			close(canceled)
		case <-release:
		}
	}))
	defer feed.Close()
	defer close(release)

	d := newMemoryDaemon(t, filepath.Join(savedConfigDir(t), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: feed.URL, SendHWID: true}}
	cfg, _ = members.Refresh(cfg, "feed", parseServers(t, linkA))
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	originalMember := cfg.ActiveSubscriptionMembers("feed")[0]
	result := make(chan error, 1)
	go func() { result <- d.RefreshSubscription(t.Context(), "feed") }()
	select {
	case sent := <-requests:
		if !sent {
			t.Fatal("opted-in refresh did not send the installation ID")
		}
	case err := <-result:
		t.Fatalf("refresh never reached provider: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("refresh never reached provider")
	}

	next := d.Config()
	next.Subscriptions[0].SendHWID = false
	if err := d.Apply(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("provider did not observe cancellation after Apply")
	}
	select {
	case err := <-result:
		if !errors.Is(err, ErrStaleRevision) {
			t.Fatalf("canceled refresh did not report a stale revision: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled refresh did not return")
	}
	if err := d.RefreshSubscription(t.Context(), "feed"); err != nil {
		t.Fatal(err)
	}
	if <-requests {
		t.Fatal("refresh after revocation still sent the installation ID")
	}
	members := d.Config().ActiveSubscriptionMembers("feed")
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
