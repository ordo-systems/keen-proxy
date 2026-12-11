package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"reflect"
	"slices"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/publicip"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

// ErrPanelAccess reports an operation that needs management credentials rather
// than a token-exempt session.
var ErrPanelAccess = errors.New("panel token required for protected settings")

var errDNSConnectionNotApplied = errors.New("Apply connection changes first")

type restrictedKey struct{}

// RestrictPanelAccess marks an operation from a caller without the panel token.
// The caller can still edit general configuration; this is not an egress sandbox.
func RestrictPanelAccess(ctx context.Context) context.Context {
	return context.WithValue(ctx, restrictedKey{}, true)
}

// CheckPanelAccess compares restricted edits with the configuration they
// replace. Call it under the same lock as the configuration commit.
func CheckPanelAccess(ctx context.Context, current, next *model.Config) error {
	if ctx.Value(restrictedKey{}) == nil {
		return nil
	}
	if current == nil || !reflect.DeepEqual(current.API, next.API) ||
		dnsClientIPNeedsToken(current.DNS, next.DNS) || !dnsDestinationsApproved(current, next) {
		return ErrPanelAccess
	}
	for _, feed := range next.Subscriptions {
		if feedNeedsToken(current.SubscriptionByID(feed.ID), feed) {
			return ErrPanelAccess
		}
	}
	if nativeRuleSetsNeedToken(current, next) {
		return ErrPanelAccess
	}
	return nil
}

// CheckDNSProbeAccess applies the same destination policy as Apply and refuses
// to probe through a connection profile that is not running yet.
func CheckDNSProbeAccess(ctx context.Context, current, next *model.Config) error {
	if ctx.Value(restrictedKey{}) != nil {
		if !dnsDestinationsApproved(current, next) {
			return ErrPanelAccess
		}
	} else if next.DNS.Route == "connection" && !dnsRouteMatches(current, next) {
		return errDNSConnectionNotApplied
	}
	return nil
}

func feedNeedsToken(previous *model.Subscription, next model.Subscription) bool {
	if previous != nil && previous.URL == next.URL {
		return next.SendHWID && !previous.SendHWID
	}
	// Retaining an opt-in for one URL does not authorize sending its HWID to another.
	if next.SendHWID {
		return true
	}
	u, err := url.Parse(next.URL)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && subscription.LocalLiteralEndpoint(u).IsValid()
}

// dnsDestination keeps both the request identity (including its transport,
// TLS name and DoH path) and the effective socket destination. Unused pins and
// DNS interception settings do not grant any additional destinations.
type dnsDestination struct {
	model.Upstream
	dialIP netip.Addr
}

func dnsTarget(policy model.DNS, u model.Upstream) dnsDestination {
	host := u.Host
	// Match dnsfront's bootstrap lookup even for numeric upstream hosts.
	if pin := policy.Bootstrap[host]; pin != "" {
		host = pin
	}
	ip, _ := netip.ParseAddr(host)
	return dnsDestination{Upstream: u, dialIP: ip}
}

// Permission to use a resolver does not let a token-exempt editor disclose
// client addresses to it. An existing opt-in covers only the same recipient.
func dnsClientIPNeedsToken(before, after model.DNS) bool {
	if after.ClientIPUpstream == "" {
		return false
	}
	if before.ClientIPUpstream == "" {
		return true
	}
	previous, previousErr := model.ParseUpstream(before.ClientIPUpstream)
	next, nextErr := model.ParseUpstream(after.ClientIPUpstream)
	return previousErr != nil || nextErr != nil || dnsTarget(before, previous) != dnsTarget(after, next)
}

func dnsDestinationsApproved(current, next *model.Config) bool {
	var before model.DNS
	if current != nil {
		before = current.DNS
	}
	after := next.DNS
	tunneled := after.Route == "connection"
	if tunneled && (before.Route != "connection" || before.Connection != after.Connection ||
		(before.Failure == "direct") != (after.Failure == "direct") || !dnsRouteMatches(current, next)) {
		return false
	}
	// The legacy fallback is a separate route; even a new public fallback
	// needs approval. It is not used at all in explicit routing modes.
	if after.Route == "" && after.Fallback != "" && !sameDNSFallback(before, after) {
		return false
	}
	var approved map[dnsDestination]struct{}
	for _, raw := range after.Upstreams {
		u, err := model.ParseUpstream(raw)
		if err != nil {
			return false
		}
		target := dnsTarget(after, u)
		if !tunneled {
			if publicip.Allowed(target.dialIP) {
				continue
			}
			if before.Route == "connection" {
				return false
			}
		}
		if approved == nil {
			approved = make(map[dnsDestination]struct{}, len(before.Upstreams))
			for _, raw := range before.Upstreams {
				if u, err := model.ParseUpstream(raw); err == nil {
					approved[dnsTarget(before, u)] = struct{}{}
				}
			}
		}
		if _, ok := approved[target]; !ok {
			return false
		}
	}
	return true
}

func sameDNSFallback(before, after model.DNS) bool {
	if before.Route != "" {
		return false
	}
	old, oldErr := model.ParseDNSFallback(before.Fallback)
	next, nextErr := model.ParseDNSFallback(after.Fallback)
	return oldErr == nil && nextErr == nil && dnsTarget(before, old) == dnsTarget(after, next)
}

// dnsRouteMatches compares only the applied profiles the DNS route can use:
// fallback connections, their exact detours, or the selected feed's members.
func dnsRouteMatches(current, next *model.Config) bool {
	if current == nil {
		return false
	}
	id := next.DNS.Connection
	before, after := current.SubscriptionByID(id), next.SubscriptionByID(id)
	var profiles []string
	if before == nil && after == nil {
		profiles = next.Chain(id)
	} else {
		if before == nil || after == nil || before.Disabled != after.Disabled || before.URL != after.URL ||
			before.Mode != after.Mode || before.Selected != after.Selected || before.SelectionRequired != after.SelectionRequired {
			return false
		}
		profiles = next.SubscriptionMembers(id)
		if !slices.Equal(current.SubscriptionMembers(id), profiles) {
			return false
		}
	}
	for _, id := range profiles {
		if id == model.TargetDirect {
			continue
		}
		a, b := findDNSProfile(current, id), findDNSProfile(next, id)
		if !sameDNSProfile(a, b) || b.Detour != "" &&
			!sameDNSProfile(findDNSProfile(current, b.Detour), findDNSProfile(next, b.Detour)) {
			return false
		}
	}
	return true
}

func findDNSProfile(cfg *model.Config, id string) *model.Connection {
	for i := range cfg.Connections {
		if cfg.Connections[i].ID == id {
			return &cfg.Connections[i]
		}
	}
	return nil
}

func sameDNSProfile(a, b *model.Connection) bool {
	if a == nil || b == nil {
		return false
	}
	before, after := *a, *b
	before.Name, after.Name = "", ""
	if reflect.DeepEqual(before, after) {
		return true
	}
	// The applied YAML and draft JSON can represent raw profile numbers with
	// different Go types. Compare the effective API representation in that case.
	old, oldErr := json.Marshal(before)
	new, newErr := json.Marshal(after)
	return oldErr == nil && newErr == nil && bytes.Equal(old, new)
}

// nativeRuleSetsNeedToken requires management credentials to introduce a new
// native SRS source, change a committed source's URL or GeoSite selection, or
// set a different shared GeoSite catalog URL. Reordering existing sources or
// refreshing their digest/metadata stays allowed for trusted peers.
func nativeRuleSetsNeedToken(current, next *model.Config) bool {
	if next.GeoSiteURL != "" && (current == nil || next.GeoSiteURL != current.GeoSiteURL) {
		return true
	}
	for _, source := range next.NativeRuleSets {
		prior, ok := nativeSRSSource(current, source.ID)
		if !ok || source.URL != prior.URL || source.GeoSiteTags != prior.GeoSiteTags {
			return true
		}
	}
	return false
}
