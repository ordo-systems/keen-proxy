package daemon

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/stretchr/testify/require"
)

func TestSavedTLSRequiredLinkLeavesManagementAvailable(t *testing.T) {
	for _, tc := range []struct {
		protocol string
		disabled bool
		feed     bool
	}{
		{protocol: "hy2", disabled: true},
		{protocol: "hysteria2", disabled: true},
		{protocol: "anytls", disabled: true},
		{protocol: "anytls"},
		{protocol: "hy2", feed: true},
	} {
		t.Run(fmt.Sprintf("%s/disabled=%t/feed=%t", tc.protocol, tc.disabled, tc.feed), func(t *testing.T) {
			holdMemoryLimit(t)
			cfg := quietConfig(t)
			const credentials = "fixture-link-password"
			prefix := tc.protocol + "://" + credentials + "@198.51.100.42:443?security="
			corrected, invalid := prefix+"tls", prefix+"NONE"
			cfg.Connections = []model.Connection{{ID: "saved", Type: model.ConnLink, Link: corrected, Disabled: tc.disabled}}
			if tc.feed {
				cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://feed.example/sub"}}
				cfg.Connections[0].Subscription = "feed"
			}
			// Write the v1.1.0 managed shape using valid settings first, then
			// seed the legacy value directly so this exercises the real loader.
			path := writeSavedConfig(t, cfg)
			require.NoError(t, configstore.Migrate(path))
			raw, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Contains(t, string(raw), corrected, "managed settings do not contain the fixture link")
			require.NoError(t, os.WriteFile(path, []byte(strings.Replace(string(raw), corrected, invalid, 1)), 0o600))
			loaded, err := configstore.Load(path)
			require.NoError(t, err, "load previously saved settings")
			require.Equal(t, invalid, loaded.Connections[0].Link, "loading changed the legacy entry")
			require.Equal(t, tc.disabled, loaded.Connections[0].Disabled, "loading changed the legacy entry")
			stale := [3]string{"nat", "PREROUTING", netfilter.ChainTCP}
			runner := &recoveryFirewall{jumps: map[[3]string]bool{stale: true}, chains: make(map[[2]string]bool)}
			d := newMemoryDaemon(t, path, runner)
			t.Cleanup(d.shutdown)
			d.mu.Lock()
			blocked, err := d.startLocked(t.Context(), d.applyLocked)
			d.mu.Unlock()
			require.NoError(t, err, "unexpected startup")
			require.Equal(t, tc.disabled, blocked == nil, "unexpected startup: blocked=%t", blocked != nil)
			require.Equal(t, tc.disabled, d.Status(t.Context()).Firewall, "unexpected startup firewall state")
			if !tc.disabled {
				require.False(t, runner.jumps[stale], "legacy link left interception active")
				reason := lastAudit(t, d, "Start keenProxy without interception")
				repair := "correct or disable the link and apply"
				if tc.feed {
					repair = "refresh the subscription or disable it and apply"
				}
				require.Contains(t, reason, `"saved"`, "startup reason must identify the TLS problem and remedy without exposing the link: %q", reason)
				require.Contains(t, reason, "TLS is required", "startup reason must identify the TLS problem and remedy without exposing the link: %q", reason)
				require.Contains(t, reason, repair, "startup reason must identify the TLS problem and remedy without exposing the link: %q", reason)
				require.NotContains(t, reason, credentials, "startup reason must not expose credentials: %q", reason)
				require.NotContains(t, reason, "198.51.100.42", "startup reason must not expose endpoint: %q", reason)
			}

			// An unrelated edit may retain an already-disabled entry. Turning
			// off an enabled entry may also recover interception before repair.
			setDisabled := func(c *model.Config, disabled bool) {
				if tc.feed {
					c.Subscriptions[0].Disabled = disabled
				} else {
					c.Connections[0].Disabled = disabled
				}
			}
			draft := d.Config()
			setDisabled(draft, true)
			draft.Failover.Interval++
			require.NoError(t, d.Apply(t.Context(), draft), "Apply with the saved link disabled")
			if blocked != nil {
				select {
				case <-blocked:
				default:
					require.Fail(t, "disabling the legacy link did not release management-only startup")
				}
			}
			loaded, err = configstore.Load(path)
			require.NoError(t, err, "disabled legacy link did not survive Apply and reload")
			require.Equal(t, invalid, loaded.Connections[0].Link, "disabled legacy link did not survive Apply and reload")
			require.Equal(t, draft.Failover.Interval, loaded.Failover.Interval, "disabled legacy link did not survive Apply and reload")
			require.True(t, loaded.Connections[0].Disabled || loaded.FeedDisabled(loaded.Connections[0].Subscription),
				"disabled legacy link did not survive Apply and reload")
			draft = d.Config()
			setDisabled(draft, false)
			require.ErrorContains(t, d.Apply(t.Context(), draft), "TLS is required", "Apply must not re-enable the invalid link")
			require.True(t, d.Status(t.Context()).Firewall, "rejected activation disturbed interception")
			if tc.protocol == "anytls" && engine.BuildVariant != "lite" {
				draft = d.Config()
				draft.Connections[0].Disabled = false
				draft.Connections[0].Link = corrected
				require.NoError(t, d.Apply(t.Context(), draft), "could not enable the corrected link")
			}
		})
	}
}
