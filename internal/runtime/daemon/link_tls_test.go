package daemon

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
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
			if err := configstore.Migrate(path); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(raw), corrected) {
				t.Fatal("managed settings do not contain the fixture link")
			}
			if err := os.WriteFile(path, []byte(strings.Replace(string(raw), corrected, invalid, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := configstore.Load(path)
			if err != nil {
				t.Fatalf("load previously saved settings: %v", err)
			}
			if loaded.Connections[0].Link != invalid || loaded.Connections[0].Disabled != tc.disabled {
				t.Fatal("loading changed the legacy entry")
			}
			stale := [3]string{"nat", "PREROUTING", netfilter.ChainTCP}
			runner := &recoveryFirewall{jumps: map[[3]string]bool{stale: true}, chains: make(map[[2]string]bool)}
			d := newMemoryDaemon(t, path, runner)
			t.Cleanup(d.shutdown)
			d.mu.Lock()
			blocked, err := d.startLocked(t.Context(), d.applyLocked)
			d.mu.Unlock()
			if err != nil || (blocked == nil) != tc.disabled || d.Status(t.Context()).Firewall != tc.disabled {
				t.Fatalf("unexpected startup: blocked=%t error=%v", blocked != nil, err)
			}
			if !tc.disabled {
				if runner.jumps[stale] {
					t.Fatal("legacy link left interception active")
				}
				reason := lastAudit(t, d, "Start keenProxy without interception")
				repair := "correct or disable the link and apply"
				if tc.feed {
					repair = "refresh the subscription or disable it and apply"
				}
				if !strings.Contains(reason, `"saved"`) || !strings.Contains(reason, "TLS is required") || !strings.Contains(reason, repair) ||
					strings.Contains(reason, credentials) || strings.Contains(reason, "198.51.100.42") {
					t.Fatalf("startup reason must identify the TLS problem and remedy without exposing the link: %q", reason)
				}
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
			if err := d.Apply(t.Context(), draft); err != nil {
				t.Fatalf("Apply with the saved link disabled: %v", err)
			}
			if blocked != nil {
				select {
				case <-blocked:
				default:
					t.Fatal("disabling the legacy link did not release management-only startup")
				}
			}
			loaded, err = configstore.Load(path)
			if err != nil || loaded.Connections[0].Link != invalid || loaded.Failover.Interval != draft.Failover.Interval ||
				!loaded.Connections[0].Disabled && !loaded.FeedDisabled(loaded.Connections[0].Subscription) {
				t.Fatalf("disabled legacy link did not survive Apply and reload: %v", err)
			}
			draft = d.Config()
			setDisabled(draft, false)
			if err := d.Apply(t.Context(), draft); err == nil || !strings.Contains(err.Error(), "TLS is required") {
				t.Fatalf("Apply must not re-enable the invalid link: %v", err)
			}
			if !d.Status(t.Context()).Firewall {
				t.Fatal("rejected activation disturbed interception")
			}
			if tc.protocol == "anytls" && engine.BuildVariant != "lite" {
				draft = d.Config()
				draft.Connections[0].Disabled = false
				draft.Connections[0].Link = corrected
				if err := d.Apply(t.Context(), draft); err != nil {
					t.Fatalf("could not enable the corrected link: %v", err)
				}
			}
		})
	}
}
