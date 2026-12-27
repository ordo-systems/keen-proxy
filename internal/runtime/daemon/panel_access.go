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

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/publicip"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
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
	// A token-exempt session must not disable the persistent audit trail.
	if current == nil || current.System.EffectiveLogLevel() != next.System.EffectiveLogLevel() ||
		!reflect.DeepEqual(current.API, next.API) ||
		len(newLANConfirmations(current.LAN.ConfirmedLANs, next.LAN.ConfirmedLANs)) != 0 ||
		dnsClientIPNeedsToken(current.DNS, next.DNS) || !dnsDestinationsApproved(current, next) ||
		// Records and NDMSRecords can redirect any name, so they need the same authority.
		!slices.Equal(current.DNS.Records, next.DNS.Records) ||
		current.DNS.NDMSRecords != next.DNS.NDMSRecords ||
		rawProfilesNeedToken(current, next) {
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

// checkPanelAccessLocked extends CheckPanelAccess with runtime-dependent checks
// that inspect daemon state (such as whether toggling FakeIP alters the
// effective imported NDMS DNS record set).
func (d *Daemon) checkPanelAccessLocked(ctx context.Context, current, next *model.Config, poll ndmsDNSPoll) error {
	if err := CheckPanelAccess(ctx, current, next); err != nil {
		return err
	}
	if ctx.Value(restrictedKey{}) == nil || current == nil || !current.DNS.NDMSRecords || !next.DNS.NDMSRecords {
		return nil
	}
	if current.FakeIPActive() == next.FakeIPActive() {
		return nil
	}
	var raw []model.DNSRecord
	switch {
	case poll.polled && poll.reason == "" && d.ndmsDNS.generation == poll.generation:
		raw = ndmsHostsToRecords(poll.hosts)
	case d.ndmsDNS.loaded:
		raw = ndmsHostsToRecords(d.ndmsDNS.raw)
	default:
		return nil
	}
	before := model.FilterImportedDNSRecords(raw, current.FakeIPActive())
	after := model.FilterImportedDNSRecords(raw, next.FakeIPActive())
	if !slices.Equal(before, after) {
		return ErrPanelAccess
	}
	return nil
}

// CheckProfileAccess refuses a restricted draft check that would make the engine
// construct a raw sing-box object the applied configuration does not contain.
// Construction alone can read local files named by the object.
func CheckProfileAccess(ctx context.Context, current, next *model.Config) error {
	if ctx.Value(restrictedKey{}) != nil && rawProfilesNeedToken(current, next) {
		return ErrPanelAccess
	}
	return nil
}

// rawProfilesNeedToken reports a standalone sing-box object that a tokenless
// editor may not submit. The compiler passes these objects to the engine as
// they are, and options such as TLS certificate paths, ECH config paths, or a
// tor executable make the root daemon read or run local files. A tokenless
// editor may keep an applied object under the same ID without enabling a
// previously disabled one, bind a router interface, or add an outbound that
// the subscription allowlist rebuilds unchanged.
func rawProfilesNeedToken(current, next *model.Config) bool {
	for i := range next.Connections {
		cn := &next.Connections[i]
		if !standaloneRawProfile(cn) || cn.RouterCarrierInterface() != "" ||
			cn.Endpoint == nil && allowlistedOutbound(cn.Outbound) {
			continue
		}
		var before *model.Connection
		if current != nil {
			before = findDNSProfile(current, cn.ID)
		}
		if !standaloneRawProfile(before) || (before.Disabled && !cn.Disabled) ||
			!sameJSON([2]map[string]any{before.Outbound, before.Endpoint}, [2]map[string]any{cn.Outbound, cn.Endpoint}) {
			return true
		}
	}
	return false
}

// standaloneRawProfile reports a sing-box object compiled without the
// subscription allowlist. Feed members are rebuilt through it at compile time.
func standaloneRawProfile(cn *model.Connection) bool {
	return cn != nil && cn.Type == model.ConnSingBox && cn.Subscription == ""
}

func allowlistedOutbound(o map[string]any) bool {
	safe, ok := subscription.SanitizeOutbound(o)
	return ok && sameJSON(safe, o)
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

// dnsDestinationsApproved checks which DNS routes and resolvers a token-exempt
// caller may use without changing the applied egress permissions.
func dnsDestinationsApproved(current, next *model.Config) bool {
	var before model.DNS
	if current != nil {
		before = current.DNS
	}
	after := next.DNS
	if after.Route == "connection" {
		if before.Route != "connection" || before.Connection != after.Connection ||
			(before.Failure == "direct") != (after.Failure == "direct") || !dnsRouteMatches(current, next) {
			return false
		}
	} else if before.Route == "connection" {
		// Applied tunnel destinations do not grant any direct destinations.
		before.Upstreams = nil
	}
	return dnsFallbacksApproved(before, after) && dnsUpstreamsApproved(before, after)
}

func dnsFallbacksApproved(before, after model.DNS) bool {
	// The legacy fallback is a separate route; even a new public fallback
	// needs approval. It is not used at all in explicit routing modes.
	if after.Route == "" && after.Fallback != "" && !sameDNSFallback(before, after) {
		return false
	}
	// The opt-in UDP fallback uses the literal endpoint, never a bootstrap pin.
	if after.UDPFallback == "" {
		return true
	}
	old, oldErr := netip.ParseAddrPort(before.UDPFallback)
	next, nextErr := netip.ParseAddrPort(after.UDPFallback)
	return oldErr == nil && nextErr == nil && old == next
}

func dnsUpstreamsApproved(before, after model.DNS) bool {
	var approved map[dnsDestination]struct{}
	for _, raw := range after.Upstreams {
		u, err := model.ParseUpstream(raw)
		if err != nil {
			return false
		}
		target := dnsTarget(after, u)
		if after.Route != "connection" && publicip.Allowed(target.dialIP) {
			continue
		}
		if approved == nil {
			approved = dnsUpstreamTargets(before)
		}
		if _, ok := approved[target]; !ok {
			return false
		}
	}
	return true
}

// dnsUpstreamTargets indexes parsed destinations, not raw strings or positions.
func dnsUpstreamTargets(policy model.DNS) map[dnsDestination]struct{} {
	targets := make(map[dnsDestination]struct{}, len(policy.Upstreams))
	for _, raw := range policy.Upstreams {
		if u, err := model.ParseUpstream(raw); err == nil {
			targets[dnsTarget(policy, u)] = struct{}{}
		}
	}
	return targets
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
	if !sameDNSFeedRoute(before, after) {
		return false
	}
	var profiles []string
	if after == nil {
		profiles = next.Chain(id)
	} else {
		profiles = next.SubscriptionMembers(id)
		if !slices.Equal(current.SubscriptionMembers(id), profiles) {
			return false
		}
	}
	for _, id := range profiles {
		if id == model.TargetDirect {
			continue
		}
		if !sameDNSRouteProfile(current, next, id) {
			return false
		}
	}
	return true
}

// sameDNSFeedRoute compares feed selection settings, excluding display and
// refresh metadata. Neither route resolves to a feed when both are nil.
func sameDNSFeedRoute(before, after *model.Subscription) bool {
	if before == nil || after == nil {
		return before == after
	}
	return before.Disabled == after.Disabled && before.URL == after.URL &&
		before.Mode == after.Mode && before.Selected == after.Selected &&
		before.SelectionRequired == after.SelectionRequired &&
		slices.Equal(before.ManualBackups, after.ManualBackups)
}

// sameDNSRouteProfile checks the exact carrier, not its fallback chain.
func sameDNSRouteProfile(current, next *model.Config, id string) bool {
	a, b := findDNSProfile(current, id), findDNSProfile(next, id)
	return sameDNSProfile(a, b) && (b.Detour == "" ||
		sameDNSProfile(findDNSProfile(current, b.Detour), findDNSProfile(next, b.Detour)))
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
	return sameJSON(before, after)
}

// sameJSON compares values by their API representation when they differ in Go:
// the applied YAML and draft JSON can give raw profile numbers different types.
func sameJSON(a, b any) bool {
	if reflect.DeepEqual(a, b) {
		return true
	}
	old, oldErr := json.Marshal(a)
	new, newErr := json.Marshal(b)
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
