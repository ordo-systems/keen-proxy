package model

import "testing"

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
	if err := c.Validate(); err == nil || err.Error() != want {
		t.Fatalf("Validate() =\n%v\nwant:\n%s", err, want)
	}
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
			if err := c.Validate(); err != nil {
				t.Fatalf("Validate() rejected refresh interval %d: %v", tt.interval, err)
			}
		})
	}
}
