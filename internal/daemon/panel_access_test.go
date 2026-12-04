package daemon

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// A tokenless editor must not change panel access, even when a token holder
// changed it after the editor read the configuration.
func TestRestrictedApplyKeepsCommittedPanelAccess(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	base := quietConfig(t)
	base.API.NoTokenFrom = []string{"192.168.7.0/24"}
	if err := d.Apply(t.Context(), base); err != nil {
		t.Fatal(err)
	}
	read := d.Config().Clone()
	read.Revision = "" // Older clients send no revision.

	narrowed := d.Config().Clone()
	narrowed.API.NoTokenFrom = nil
	if err := d.Apply(t.Context(), narrowed); err != nil {
		t.Fatal(err)
	}
	restricted := RestrictPanelAccess(t.Context())
	if err := d.Apply(restricted, read); !errors.Is(err, ErrPanelAccess) {
		t.Fatalf("tokenless Apply over a newer panel access change: %v", err)
	}
	if got := d.Config().API.NoTokenFrom; len(got) != 0 {
		t.Fatalf("tokenless Apply restored token-exempt networks: %v", got)
	}

	edit := d.Config().Clone()
	edit.Revision = ""
	edit.Groups = append(edit.Groups, model.Group{Name: "g", Target: model.TargetDirect, Entries: []string{"example.com"}})
	if err := d.Apply(restricted, edit); err != nil {
		t.Fatalf("tokenless Apply without panel access changes: %v", err)
	}
	if !slices.ContainsFunc(d.Config().Groups, func(g model.Group) bool { return g.Name == "g" }) {
		t.Fatal("tokenless routing change was not committed")
	}
}

func TestRestrictedApplyKeepsCommittedDNSTargets(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	base := quietConfig(t)
	base.DNS.Route = "direct"
	base.DNS.Upstreams = []string{"127.0.0.1"}
	if err := d.Apply(t.Context(), base); err != nil {
		t.Fatal(err)
	}

	stale := d.Config()
	stale.Revision = "" // The authorization check also covers clients without revisions.
	next := d.Config()
	next.DNS.Upstreams = []string{"127.0.0.2"}
	if err := d.Apply(t.Context(), next); err != nil {
		t.Fatal(err)
	}

	ctx := RestrictPanelAccess(t.Context())
	if err := d.Apply(ctx, stale); !errors.Is(err, ErrPanelAccess) {
		t.Fatalf("tokenless Apply would restore a removed DNS target: %v", err)
	}
	if _, err := d.CheckDNS(ctx, stale); !errors.Is(err, ErrPanelAccess) {
		t.Fatalf("tokenless CheckDNS would probe a removed DNS target: %v", err)
	}
	if got := d.Config().DNS.Upstreams; !slices.Equal(got, next.DNS.Upstreams) {
		t.Fatalf("the refused Apply changed the committed resolver: %v", got)
	}
}

func TestRestrictedApplyProtectsDNSClientIP(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	const recipient = "https://resolver.example"
	base := quietConfig(t)
	base.DNS.Route = "direct"
	base.DNS.Upstreams = []string{recipient}
	base.DNS.Bootstrap = map[string]string{"resolver.example": "127.0.0.1"}
	if err := d.Apply(t.Context(), base); err != nil {
		t.Fatal(err)
	}

	ctx := RestrictPanelAccess(t.Context())
	draft := d.Config()
	draft.Revision = ""
	draft.DNS.ClientIPUpstream = recipient
	if err := d.Apply(ctx, draft); !errors.Is(err, ErrPanelAccess) {
		t.Fatalf("tokenless Apply enabling client IP forwarding: %v", err)
	}
	if got := d.Config().DNS.ClientIPUpstream; got != "" {
		t.Fatalf("refused Apply enabled forwarding to %q", got)
	}
	if err := d.Apply(t.Context(), draft); err != nil {
		t.Fatalf("Apply with management credentials denied: %v", err)
	}
	if got := d.Config().DNS.ClientIPUpstream; got != recipient {
		t.Fatalf("Apply with management credentials committed recipient %q, want %q", got, recipient)
	}

	disable := d.Config()
	disable.DNS.ClientIPUpstream = ""
	if err := d.Apply(ctx, disable); err != nil {
		t.Fatalf("tokenless Apply disabling client IP forwarding: %v", err)
	}
	if got := d.Config().DNS.ClientIPUpstream; got != "" {
		t.Fatalf("Apply did not disable forwarding to %q", got)
	}
}

func TestRestrictedApplyProtectsFeedDestinationAndHWID(t *testing.T) {
	const local = "http://100.64.0.5:8080/feed"
	const public = "https://provider.invalid/feed"
	sub := func(raw string, hwid bool) model.Subscription {
		return model.Subscription{ID: "feed", Mode: model.SubscriptionAuto, URL: raw, SendHWID: hwid}
	}
	for _, tc := range []struct {
		name    string
		before  []model.Subscription
		after   model.Subscription
		refused bool
	}{
		{"new local literal", nil, sub(local, false), true},
		{"new public URL", nil, sub(public, false), false},
		{"new local IPv6 literal", nil, sub("http://[fe80::1%25eth0]:8080/feed", false), true},
		{"unchanged local and HWID", []model.Subscription{sub(local, true)}, sub(local, true), false},
		{"changed local path", []model.Subscription{sub(local, false)}, sub(local+"/next", false), true},
		{"change from local to public", []model.Subscription{sub(local, false)}, sub(public, false), false},
		{"enable HWID on existing URL", []model.Subscription{sub(public, false)}, sub(public, true), true},
		{"disable HWID on existing URL", []model.Subscription{sub(public, true)}, sub(public, false), false},
		{"carry HWID opt-in to a different URL", []model.Subscription{sub(public, true)}, sub(public+"/next", true), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := &model.Config{Subscriptions: tc.before}
			before.Defaults()
			after := before.Clone()
			after.Subscriptions = []model.Subscription{tc.after}
			after.Subscriptions[0].Name = "Updated label"
			if err := CheckPanelAccess(RestrictPanelAccess(t.Context()), before, after); (err != nil) != tc.refused ||
				err != nil && !errors.Is(err, ErrPanelAccess) {
				t.Fatalf("tokenless Apply refusal = %t, want %t: %v", err != nil, tc.refused, err)
			}
			if err := CheckPanelAccess(t.Context(), before, after); err != nil {
				t.Fatalf("Apply with management credentials denied: %v", err)
			}
		})
	}
}
