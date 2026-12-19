package model

import (
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"strings"
)

// Subscription selection modes.
const (
	// SubscriptionAuto selects the member with the best probe latency.
	SubscriptionAuto = "auto"
	// SubscriptionManual uses a pinned primary and optional ordered backups.
	SubscriptionManual = "manual"
)

// DefaultSubscriptionInterval is the periodic refresh cadence in seconds.
const DefaultSubscriptionInterval = 600

// Subscription is a remote server feed. Its servers are materialized as
// connections carrying Connection.Subscription, and routing targets the
// subscription ID itself; the daemon selects the active member at runtime.
type Subscription struct {
	ID       string `yaml:"id" json:"id"`
	Name     string `yaml:"name" json:"name"`
	URL      string `yaml:"url" json:"url"`
	Disabled bool   `yaml:"disabled,omitempty" json:"disabled,omitempty"`
	// SendHWID opts this feed into the installation ID header.
	SendHWID bool `yaml:"send_hwid,omitempty" json:"send_hwid,omitempty"`
	// UserAgent overrides the default KeenProxy User-Agent for this feed.
	UserAgent string `yaml:"user_agent,omitempty" json:"user_agent,omitempty"`
	// Mode is auto (best latency) or manual (Selected member).
	Mode string `yaml:"mode" json:"mode"`
	// Selected names a member connection for manual mode.
	Selected string `yaml:"selected,omitempty" json:"selected,omitempty"`
	// ManualBackups lists additional allowed members in failover order.
	ManualBackups []string `yaml:"manual_backups,omitempty" json:"manual_backups,omitempty"`
	// SelectionRequired distinguishes a lost manual pin from a new feed.
	// The route stays blocked until the operator changes the selection or mode.
	SelectionRequired bool `yaml:"selection_required,omitempty" json:"selection_required,omitempty"`
	// AutoUpdate refreshes the feed periodically and when its tunnel fails.
	AutoUpdate bool `yaml:"auto_update" json:"auto_update"`
	// RefreshInterval is the periodic cadence in seconds; zero uses the default.
	RefreshInterval int `yaml:"refresh_interval,omitempty" json:"refresh_interval,omitempty"`
}

// SameSubscription compares settings, including the order of manual backups.
// An omitted backup list and an empty array both mean a pinned primary.
func SameSubscription(a, b Subscription) bool {
	if !slices.Equal(a.ManualBackups, b.ManualBackups) {
		return false
	}
	a.ManualBackups, b.ManualBackups = nil, nil
	return reflect.DeepEqual(a, b)
}

// SubscriptionByID returns the subscription with the given ID, or nil.
func (c *Config) SubscriptionByID(id string) *Subscription {
	for i := range c.Subscriptions {
		if c.Subscriptions[i].ID == id {
			return &c.Subscriptions[i]
		}
	}
	return nil
}

// SubscriptionMembers lists connection IDs owned by a subscription in
// configuration order, including disabled members.
func (c *Config) SubscriptionMembers(id string) []string {
	var out []string
	for _, cn := range c.Connections {
		if cn.Subscription == id {
			out = append(out, cn.ID)
		}
	}
	return out
}

// FeedDisabled reports whether a subscription is switched off. Members of a
// disabled feed are inactive even when their own disabled flag is clear: they
// must not compile, probe, or carry traffic until the feed is enabled again.
func (c *Config) FeedDisabled(subID string) bool {
	if subID == "" {
		return false
	}
	s := c.SubscriptionByID(subID)
	return s != nil && s.Disabled
}

// ActiveSubscriptionMembers lists enabled member IDs. An empty result means
// the subscription has no usable exit and must block, never fall through.
func (c *Config) ActiveSubscriptionMembers(id string) []string {
	var out []string
	for _, cn := range c.Connections {
		if cn.Subscription == id && !cn.Disabled {
			out = append(out, cn.ID)
		}
	}
	return out
}

// maxSubscriptionUserAgentBytes caps the saved User-Agent so an oversized
// header cannot fail every refresh with a generic fetch error.
const maxSubscriptionUserAgentBytes = 512

// NormalizeSubscriptionUserAgent validates a configured HTTP User-Agent value
// and trims surrounding ASCII spaces. Empty means the client default. ASCII
// controls, including tabs and DEL, are rejected before trimming so header
// injection or line breaks cannot hide at the ends of the value. After
// trimming, values longer than 512 UTF-8 bytes are rejected.
func NormalizeSubscriptionUserAgent(raw string) (string, error) {
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return "", errors.New("user_agent cannot contain ASCII control characters")
		}
	}
	ua := strings.Trim(raw, " ")
	if len(ua) > maxSubscriptionUserAgentBytes {
		return "", fmt.Errorf("user_agent cannot exceed %d bytes", maxSubscriptionUserAgentBytes)
	}
	return ua, nil
}

func (c *Config) defaultsSubscriptions() {
	for i := range c.Subscriptions {
		s := &c.Subscriptions[i]
		if s.Mode == "" {
			s.Mode = SubscriptionAuto
		}
		if s.AutoUpdate && s.RefreshInterval == 0 {
			s.RefreshInterval = DefaultSubscriptionInterval
		}
		if ua, err := NormalizeSubscriptionUserAgent(s.UserAgent); err == nil {
			s.UserAgent = ua
		}
	}
}

// validateSubscriptions reports definition errors before cross-reference errors.
func (c *Config) validateSubscriptions(add func(string, ...any), conns map[string]*Connection) {
	subs := map[string]bool{}
	for i, s := range c.Subscriptions {
		where := fmt.Sprintf("subscriptions[%d] %q", i, s.ID)
		switch {
		case s.ID == "":
			add("subscriptions[%d]: empty id", i)
		case s.ID == TargetDirect || s.ID == TargetBlock:
			add("%s: id %q is reserved", where, s.ID)
		case subs[s.ID]:
			add("%s: duplicate id", where)
		case conns[s.ID] != nil:
			add("%s: id collides with a connection; targets share one namespace", where)
		}
		subs[s.ID] = true
		c.validateSubscriptionSettings(s, where, add, conns)
		if s.AutoUpdate && s.RefreshInterval < 60 {
			add("%s: refresh_interval must be at least 60 s", where)
		}
	}
	memberCounts := c.validateSubscriptionMembers(add, subs)
	c.validateSubscriptionSelectorTags(add)
	c.validateSubscriptionFallbacks(add, memberCounts)
	c.validateSubscriptionSelections(add)
}

func validSubscriptionURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// validateSubscriptionSettings checks the feed URL and selection settings.
func (c *Config) validateSubscriptionSettings(s Subscription, where string, add func(string, ...any), conns map[string]*Connection) {
	if !validSubscriptionURL(s.URL) {
		add("%s: url must be http:// or https://", where)
	}
	if _, err := NormalizeSubscriptionUserAgent(s.UserAgent); err != nil {
		add("%s: %v", where, err)
	}
	switch s.Mode {
	case SubscriptionAuto:
		if len(s.ManualBackups) != 0 {
			add("%s: manual_backups is only used in manual mode", where)
		}
		if s.Selected != "" {
			add("%s: selected is only used in manual mode", where)
		}
		if s.SelectionRequired {
			add("%s: selection_required is only used in manual mode", where)
		}
	case SubscriptionManual:
		c.validateManualSubscription(s, where, add, conns)
	default:
		add("%s: unknown mode %q (auto or manual)", where, s.Mode)
	}
}

// validateManualSubscription keeps a fresh or selection-required feed editable
// without a primary, but only a pinned feed may have backups.
func (c *Config) validateManualSubscription(s Subscription, where string, add func(string, ...any), conns map[string]*Connection) {
	if len(s.ManualBackups) != 0 && s.Selected == "" {
		add("%s: manual_backups requires selected", where)
	}
	if !s.validManualBackups(conns) {
		add("%s: manual_backups must contain distinct members other than selected", where)
	}
	if s.Selected != "" {
		if s.SelectionRequired {
			add("%s: selection_required and selected are mutually exclusive", where)
		}
	} else if !s.SelectionRequired && slices.ContainsFunc(c.Connections, func(cn Connection) bool { return cn.Subscription == s.ID }) {
		add("%s: manual mode requires selected", where)
	}
}

func (s Subscription) validManualBackups(conns map[string]*Connection) bool {
	seen := map[string]bool{s.Selected: true}
	for _, id := range s.ManualBackups {
		if cn := conns[id]; cn == nil || cn.Subscription != s.ID || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

// validateSubscriptionMembers counts even orphaned and duplicate members so
// fallback diagnostics can report every colliding definition.
func (c *Config) validateSubscriptionMembers(add func(string, ...any), subs map[string]bool) map[string]int {
	counts := map[string]int{}
	for i, cn := range c.Connections {
		if cn.Subscription == "" {
			continue
		}
		counts[cn.ID]++
		where := fmt.Sprintf("connections[%d] %q", i, cn.ID)
		if !subs[cn.Subscription] {
			add("%s: unknown subscription %q", where, cn.Subscription)
		}
		if cn.Fallback != "" {
			add("%s: subscription members cannot have a fallback; the subscription selects the exit", where)
		}
	}
	return counts
}

// validateSubscriptionSelectorTags guards the compiler's generated engine tags.
func (c *Config) validateSubscriptionSelectorTags(add func(string, ...any)) {
	for i, s := range c.Subscriptions {
		generated := SubscriptionTagPrefix + s.ID
		for _, cn := range c.Connections {
			if cn.ID == generated {
				add("subscriptions[%d] %q: selector tag %q collides with a connection id", i, s.ID, generated)
			}
		}
	}
}

func (c *Config) validateSubscriptionFallbacks(add func(string, ...any), memberCounts map[string]int) {
	for i, cn := range c.Connections {
		if cn.Fallback == "" {
			continue
		}
		for range memberCounts[cn.Fallback] {
			add("connections[%d] %q: fallback cannot target subscription member %q; target the subscription instead", i, cn.ID, cn.Fallback)
		}
	}
}

// validateSubscriptionSelections accepts a selected ID if any definition is a
// member, even if a duplicate with that ID is already known to be invalid.
func (c *Config) validateSubscriptionSelections(add func(string, ...any)) {
	for i, s := range c.Subscriptions {
		if s.Mode != SubscriptionManual || s.Selected == "" {
			continue
		}
		found := slices.ContainsFunc(c.Connections, func(cn Connection) bool {
			return cn.ID == s.Selected && cn.Subscription == s.ID
		})
		if !found {
			add("subscriptions[%d] %q: selected %q must be a member connection", i, s.ID, s.Selected)
		}
	}
}

// subscriptionTarget reports whether id names a configured subscription.
func (c *Config) subscriptionTarget(id string) bool {
	return c.SubscriptionByID(id) != nil
}

// dnsChainIDs expands a DNS connection target into the connection IDs whose
// raw types must guarantee a tunnel. Subscriptions expand to their members.
func (c *Config) dnsChainIDs(id string) []string {
	if c.subscriptionTarget(id) {
		return c.SubscriptionMembers(id)
	}
	return c.Chain(id)
}
