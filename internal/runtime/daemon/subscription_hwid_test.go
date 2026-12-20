package daemon

import (
	"encoding/hex"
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
	"github.com/stretchr/testify/require"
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
		_, _, err := d.FetchSubscription(t.Context(), feed.URL, sendHWID, "", subscription.AllowLocalLiteral)
		require.NoError(t, err)
	}
	fetch(d, false)
	require.Empty(t, received, "ordinary download sent the installation ID")
	_, err := os.Stat(path)
	require.True(t, os.IsNotExist(err), "ordinary download created an identity file: %v", err)
	fetch(d, true)
	first := received
	raw, err := hex.DecodeString(first)
	require.NoError(t, err, "opted-in download did not send a valid 128-bit identity")
	require.Len(t, raw, 16, "opted-in download did not send a valid 128-bit identity")
	info, err := os.Stat(path)
	require.NoError(t, err, "identity file not private")
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "identity file not private")
	require.Equal(t, int64(32), info.Size(), "identity file not private")

	restarted := New(options)
	cfg := stageConfig()
	cfg.Subscriptions[0].URL, cfg.Subscriptions[0].SendHWID = feed.URL, true
	restarted.cfg, _ = members.Refresh(cfg, "feed", parseServers(t, linkA))
	require.NoError(t, restarted.RefreshSubscription(t.Context(), "feed"))
	require.Equal(t, first, received, "refresh after restart did not reuse the preview identity")

	require.NoError(t, os.WriteFile(path, []byte("corrupt"), 0o600))
	received = "not contacted"
	_, _, err = New(options).FetchSubscription(t.Context(), feed.URL, true, "", subscription.AllowLocalLiteral)
	require.EqualError(t, err, "installation secret file must contain exactly 32 bytes")
	require.Equal(t, "not contacted", received, "malformed secret should not fetch")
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
	require.NoError(t, d.Apply(t.Context(), cfg))
	originalMember := cfg.ActiveSubscriptionMembers("feed")[0]
	result := make(chan error, 1)
	go func() { result <- d.RefreshSubscription(t.Context(), "feed") }()
	select {
	case sent := <-requests:
		require.True(t, sent, "opted-in refresh did not send the installation ID")
	case err := <-result:
		require.FailNowf(t, "refresh never reached provider", "%v", err)
	case <-time.After(2 * time.Second):
		require.FailNow(t, "refresh never reached provider")
	}

	next := d.Config()
	next.Subscriptions[0].SendHWID = false
	require.NoError(t, d.Apply(t.Context(), next))
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "provider did not observe cancellation after Apply")
	}
	select {
	case err := <-result:
		require.ErrorIs(t, err, ErrStaleRevision, "canceled refresh did not report a stale revision")
	case <-time.After(2 * time.Second):
		require.FailNow(t, "canceled refresh did not return")
	}
	require.NoError(t, d.RefreshSubscription(t.Context(), "feed"))
	require.False(t, <-requests, "refresh after revocation still sent the installation ID")
	activeMembers := d.Config().ActiveSubscriptionMembers("feed")
	require.Len(t, activeMembers, 1, "changing the identity policy replaced the active server")
	require.Equal(t, originalMember, activeMembers[0], "changing the identity policy replaced the active server")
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
				require.NoError(t, os.WriteFile(target, make([]byte, 32), 0o600))
				require.NoError(t, os.Symlink(target, path))
			case "insecure mode":
				require.NoError(t, os.WriteFile(path, make([]byte, 32), 0o644))
				require.NoError(t, os.Chmod(path, 0o644))
			case "writable directory":
				require.NoError(t, os.Chmod(dir, 0o770))
			case "missing directory":
				config = filepath.Join(dir, "missing", "config.yaml")
			}
			_, err := New(Options{ConfigPath: config}).loadInstallationSecret()
			require.EqualError(t, err, tc.want)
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
	require.NoError(t, a.err, "concurrent secret initialization failed")
	require.NoError(t, b.err, "concurrent secret initialization failed")
	persisted, err := New(opt).loadInstallationSecret()
	require.NoError(t, err, "concurrent first use did not agree on the persisted secret")
	require.Len(t, a.secret, 32, "concurrent first use did not agree on the persisted secret")
	require.Equal(t, a.secret, b.secret, "concurrent first use did not agree on the persisted secret")
	require.Equal(t, persisted, a.secret, "concurrent first use did not agree on the persisted secret")
}
