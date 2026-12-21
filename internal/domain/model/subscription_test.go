package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func subscriptionConfig() *Config {
	c := &Config{}
	c.Subscriptions = []Subscription{{ID: "feed", Name: "Feed", URL: "https://provider.example/sub", Mode: SubscriptionAuto, AutoUpdate: true}}
	c.Connections = []Connection{
		{ID: "feed-aaa", Name: "A", Type: ConnLink, Link: "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls#A", Subscription: "feed"},
		{ID: "feed-bbb", Name: "B", Type: ConnLink, Link: "trojan://pw@b.example:443#B", Subscription: "feed"},
	}
	c.Defaults()
	return c
}

func TestSubscriptionDefaults(t *testing.T) {
	c := subscriptionConfig()
	c.Subscriptions[0].Mode = ""
	c.Subscriptions[0].RefreshInterval = 0
	c.Defaults()
	s := c.Subscriptions[0]
	assert.Equal(t, SubscriptionAuto, s.Mode, "mode default")
	assert.Equal(t, DefaultSubscriptionInterval, s.RefreshInterval, "interval default")
}

func TestSubscriptionValid(t *testing.T) {
	c := subscriptionConfig()
	c.Groups = []Group{{Name: "Foreign", Target: "feed", Entries: []string{"youtube.com"}}}
	require.NoError(t, c.Validate())
}

func TestSubscriptionManualBackups(t *testing.T) {
	c := subscriptionConfig()
	c.Subscriptions = append(c.Subscriptions, Subscription{ID: "other", URL: "https://other.example/sub", Mode: SubscriptionAuto})
	c.Connections = append(c.Connections, Connection{ID: "other-bbb", Name: "C", Type: ConnLink, Link: "trojan://pw@c.example:443#C", Subscription: "other"})
	s := &c.Subscriptions[0]
	s.ManualBackups = []string{"feed-bbb"}
	require.Error(t, c.Validate(), "auto mode accepted backups")
	s.Mode, s.Selected = SubscriptionManual, "feed-aaa"
	require.NoError(t, c.Validate())
	require.Equal(t, []string{"feed-bbb"}, c.Clone().Subscriptions[0].ManualBackups, "lost backups in YAML")
	for _, invalid := range []string{"feed-aaa", "feed-bbb", "direct", "missing", "other-bbb"} {
		s.ManualBackups = []string{"feed-bbb", invalid}
		assert.Error(t, c.Validate(), "accepted backup %q", invalid)
	}
}

func TestSubscriptionManualSelection(t *testing.T) {
	c := subscriptionConfig()
	c.Subscriptions[0].Mode = SubscriptionManual
	assert.Error(t, c.Validate(), "manual mode without selected accepted")
	c.Subscriptions[0].Selected = "feed-aaa"
	require.NoError(t, c.Validate())
	c.Subscriptions[0].Selected = "outsider"
	c.Connections = append(c.Connections, Connection{ID: "outsider", Type: ConnLink, Link: "trojan://pw@c.example:443#C"})
	assert.ErrorContains(t, c.Validate(), "must be a member", "non-member selected")
	c.Subscriptions[0].Mode = SubscriptionAuto
	assert.ErrorContains(t, c.Validate(), "selected is only used in manual mode", "auto mode with selected")
}

func TestSubscriptionValidationErrors(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"bad url":        func(c *Config) { c.Subscriptions[0].URL = "ftp://x" },
		"bad mode":       func(c *Config) { c.Subscriptions[0].Mode = "random" },
		"short interval": func(c *Config) { c.Subscriptions[0].RefreshInterval = 10 },
		"dup id": func(c *Config) {
			c.Subscriptions = append(c.Subscriptions, c.Subscriptions[0])
		},
		"collision":       func(c *Config) { c.Connections[0].ID = "feed" },
		"orphan member":   func(c *Config) { c.Connections[0].Subscription = "missing" },
		"member fallback": func(c *Config) { c.Connections[0].Fallback = "feed-bbb" },
		"fallback to member": func(c *Config) {
			c.Connections = append(c.Connections, Connection{ID: "plain", Type: ConnLink, Link: "trojan://pw@c.example:443#C", Fallback: "feed-aaa"})
		},
	} {
		c := subscriptionConfig()
		mutate(c)
		assert.Error(t, c.Validate(), "%s accepted", name)
	}
}

func TestSubscriptionTargetNamespace(t *testing.T) {
	c := subscriptionConfig()
	c.Groups = []Group{{Name: "G", Target: "feed", Entries: []string{"x.com"}}}
	c.Networks = []Network{{Name: "N", CIDR: "192.168.7.0/24", Mode: ModeFull, Target: "feed"}}
	c.Clients = []Client{{Name: "C", MAC: "02:00:00:00:00:10", Mode: ModeFull, Target: "feed"}}
	require.NoError(t, c.Validate())
	c.Groups[0].Target = "unknown-feed"
	assert.Error(t, c.Validate(), "unknown subscription target accepted")
}

func TestSubscriptionYAMLRoundTrip(t *testing.T) {
	c := subscriptionConfig()
	raw, err := c.Marshal()
	require.NoError(t, err)
	back, err := Parse(raw)
	require.NoError(t, err)
	require.Len(t, back.Subscriptions, 1, "subscriptions lost")
	require.Equal(t, c.Subscriptions[0].URL, back.Subscriptions[0].URL, "subscriptions lost")
	assert.Equal(t, "feed", back.Connections[0].Subscription, "connection subscription marker lost")
}

func TestSubscriptionManualWithoutMembers(t *testing.T) {
	c := subscriptionConfig()
	c.Connections = nil
	c.Subscriptions[0].Mode = SubscriptionManual
	c.Subscriptions[0].Selected = ""
	// A fresh feed may be created in manual mode before servers materialize.
	require.NoError(t, c.Validate(), "fresh manual subscription rejected")
	c.Connections = []Connection{{ID: "feed-aaa", Type: ConnLink, Link: "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls#A", Subscription: "feed"}}
	assert.Error(t, c.Validate(), "manual mode with members but no selection accepted")
	c.Subscriptions[0].Selected = "feed-aaa"
	require.NoError(t, c.Validate())
}

func TestSubscriptionLostPinValidation(t *testing.T) {
	c := subscriptionConfig()
	sub := &c.Subscriptions[0]
	sub.Mode, sub.SelectionRequired = SubscriptionManual, true
	require.NoError(t, c.Validate(), "a blocked manual feed must remain editable")
	sub.ManualBackups = []string{"feed-bbb"}
	require.Error(t, c.Validate(), "selection_required without a primary cannot retain backups")
	sub.ManualBackups = nil
	sub.Selected = "feed-aaa"
	require.Error(t, c.Validate(), "selection_required cannot coexist with a selected member")
	sub.Selected, sub.Mode = "", SubscriptionAuto
	require.Error(t, c.Validate(), "selection_required is only meaningful in manual mode")
}

func TestSubscriptionMembers(t *testing.T) {
	c := subscriptionConfig()
	c.Connections[1].Disabled = true
	assert.Len(t, c.SubscriptionMembers("feed"), 2)
	assert.Equal(t, []string{"feed-aaa"}, c.ActiveSubscriptionMembers("feed"))
}

// Policy and DNS must target the subscription, never a raw member: a member
// reference bypasses the feed's enabled state and selection.
func TestSubscriptionMemberTargetsRejected(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"group target": func(c *Config) { c.Groups = []Group{{Name: "G", Target: "feed-aaa", Entries: []string{"x.com"}}} },
		"network target": func(c *Config) {
			c.Networks = []Network{{Name: "N", CIDR: "192.168.7.0/24", Mode: ModeFull, Target: "feed-aaa"}}
		},
		"client target": func(c *Config) {
			c.Clients = []Client{{Name: "C", MAC: "02:00:00:00:00:10", Mode: ModeFull, Target: "feed-aaa"}}
		},
		"dns connection": func(c *Config) {
			c.DNS.Route = "connection"
			c.DNS.Connection = "feed-aaa"
			c.DNS.Upstreams = []string{"https://dns.example/dns-query"}
			c.DNS.Bootstrap = map[string]string{"dns.example": "127.0.0.1"}
		},
	} {
		c := subscriptionConfig()
		mutate(c)
		assert.ErrorContains(t, c.Validate(), "target the subscription instead", "%s", name)
	}
}

func TestSubscriptionSelectorTagCollision(t *testing.T) {
	for _, tc := range []struct {
		name, feedID, tag string
	}{
		{"named feed", "feed", "subscription-feed"},
		{"empty id", "", "subscription-"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := subscriptionConfig()
			if tc.feedID == "" {
				c.Subscriptions = []Subscription{{URL: "https://feed.example/sub", Mode: SubscriptionAuto}}
				c.Connections = nil
			}
			c.Connections = append(c.Connections, Connection{ID: tc.tag, Type: ConnLink, Link: "trojan://pw@c.example:443#C"})
			assert.ErrorContains(t, c.Validate(), `selector tag "`+tc.tag+`" collides`, "generated selector tag collision accepted")
		})
	}
}

// A disabled manual selection stays a valid config; the compiler blocks the
// route until the operator chooses another server.
func TestSubscriptionDisabledManualSelectionValid(t *testing.T) {
	c := subscriptionConfig()
	c.Subscriptions[0].Mode = SubscriptionManual
	c.Subscriptions[0].Selected = "feed-aaa"
	c.Connections[0].Disabled = true
	require.NoError(t, c.Validate(), "disabled manual selection must stay configurable")
	assert.Equal(t, []string{"feed-bbb"}, c.ActiveSubscriptionMembers("feed"))
}

func TestFeedDisabled(t *testing.T) {
	c := subscriptionConfig()
	assert.False(t, c.FeedDisabled("feed"), "enabled feed reported disabled")
	assert.False(t, c.FeedDisabled(""), "empty feed reported disabled")
	c.Subscriptions[0].Disabled = true
	assert.True(t, c.FeedDisabled("feed"), "disabled feed not reported")
	assert.Equal(t, []string{TargetBlock}, c.ActiveChain("feed-aaa"), "member of a disabled feed must block")
}

func TestSameSubscription(t *testing.T) {
	assert.True(t, SameSubscription(Subscription{}, Subscription{ManualBackups: []string{}}), "omitted and empty manual backups must compare equal")
	a := Subscription{ManualBackups: []string{"a", "b"}}
	b := Subscription{ManualBackups: []string{"a", "b"}}
	assert.True(t, SameSubscription(a, b), "equal ordered manual backups must compare equal")
	b.SelectionRequired = true
	assert.False(t, SameSubscription(a, b), "different selection_required must compare unequal")
	reordered := Subscription{ManualBackups: []string{"b", "a"}}
	assert.False(t, SameSubscription(a, reordered), "reordered manual backups must compare unequal")
}

func TestSubscriptionDiagnosticsOrderAndMultiplicity(t *testing.T) {
	c := &Config{}
	c.Defaults()
	c.Subscriptions = []Subscription{
		{URL: "%", Mode: SubscriptionAuto, Selected: "unused", ManualBackups: []string{"unused"}, SelectionRequired: true, AutoUpdate: true, RefreshInterval: 59},
		{ID: "direct", URL: "https:/feed", Mode: SubscriptionAuto},
		{ID: "block", URL: "ftp://feed.example", Mode: SubscriptionAuto},
		{ID: "feed", URL: "http://feed.example", Mode: SubscriptionManual, Selected: "member", ManualBackups: []string{"backup"}},
		{ID: "feed", URL: "https://feed.example", Mode: SubscriptionManual, Selected: "outsider", SelectionRequired: true},
		{ID: "other", URL: "https://other.example", Mode: SubscriptionManual, ManualBackups: []string{"absent", "also-absent"}},
	}
	c.Connections = []Connection{
		{ID: "feed"},
		{ID: "orphan", Subscription: "missing", Fallback: "member"},
		{ID: "member", Subscription: "feed"},
		{ID: "member", Subscription: "feed"},
		{ID: "member"},
		{ID: "subscription-feed"},
		{ID: "subscription-feed"},
		{ID: "backup", Subscription: "feed"},
		{ID: "backup"},
		{ID: "outsider"},
		{ID: "other-member", Subscription: "other", Disabled: true},
	}
	for i := range c.Connections {
		c.Connections[i].Type = ConnSingBox
		c.Connections[i].Outbound = map[string]any{"type": "socks"}
	}

	// Malformed IDs still produce ordered diagnostics: backups use the last
	// definition, selection can match any member, and collisions are not deduped.
	want := `invalid configuration:
  connections[3]: duplicate id "member"
  connections[4]: duplicate id "member"
  connections[6]: duplicate id "subscription-feed"
  connections[8]: duplicate id "backup"
  subscriptions[0]: empty id
  subscriptions[0] "": url must be http:// or https://
  subscriptions[0] "": manual_backups is only used in manual mode
  subscriptions[0] "": selected is only used in manual mode
  subscriptions[0] "": selection_required is only used in manual mode
  subscriptions[0] "": refresh_interval must be at least 60 s
  subscriptions[1] "direct": id "direct" is reserved
  subscriptions[1] "direct": url must be http:// or https://
  subscriptions[2] "block": id "block" is reserved
  subscriptions[2] "block": url must be http:// or https://
  subscriptions[3] "feed": id collides with a connection; targets share one namespace
  subscriptions[3] "feed": manual_backups must contain distinct members other than selected
  subscriptions[4] "feed": duplicate id
  subscriptions[4] "feed": selection_required and selected are mutually exclusive
  subscriptions[5] "other": manual_backups requires selected
  subscriptions[5] "other": manual_backups must contain distinct members other than selected
  subscriptions[5] "other": manual mode requires selected
  connections[1] "orphan": unknown subscription "missing"
  connections[1] "orphan": subscription members cannot have a fallback; the subscription selects the exit
  subscriptions[3] "feed": selector tag "subscription-feed" collides with a connection id
  subscriptions[3] "feed": selector tag "subscription-feed" collides with a connection id
  subscriptions[4] "feed": selector tag "subscription-feed" collides with a connection id
  subscriptions[4] "feed": selector tag "subscription-feed" collides with a connection id
  connections[1] "orphan": fallback cannot target subscription member "member"; target the subscription instead
  connections[1] "orphan": fallback cannot target subscription member "member"; target the subscription instead
  subscriptions[4] "feed": selected "outsider" must be a member connection`
	require.EqualError(t, c.Validate(), want)
}

func TestSubscriptionRefreshMinimum(t *testing.T) {
	for _, tt := range []struct {
		name       string
		autoUpdate bool
		interval   int
	}{
		{"minimum with auto update", true, 60},
		{"below minimum with updates off", false, 59},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := subscriptionConfig()
			c.Subscriptions[0].AutoUpdate = tt.autoUpdate
			c.Subscriptions[0].RefreshInterval = tt.interval
			require.NoError(t, c.Validate(), "Validate() rejected refresh interval %d", tt.interval)
		})
	}
}
