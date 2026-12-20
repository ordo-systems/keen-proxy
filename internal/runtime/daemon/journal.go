package daemon

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/sagernet/sing-box/adapter"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
)

// actorKey keeps audit attribution separate from other context values.
type actorKey struct{}

// Actor identifies the initiator of an audited action.
type Actor struct {
	Who  string // user, system, watchdog
	From string // source address of the dashboard request
}

// WithActor attaches audit attribution to an operation context.
func WithActor(ctx context.Context, a Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, a)
}

func actorOf(ctx context.Context) Actor {
	if a, ok := ctx.Value(actorKey{}).(Actor); ok {
		return a
	}
	return Actor{Who: "system"}
}

// Journal returns the requested journal stream.
func (d *Daemon) Journal(k journal.Kind) *journal.Journal { return d.journals[k] }

// Mask returns a function that redacts current configuration secrets from log exports.
func (d *Daemon) Mask() func(string) string { return journal.Masker(d.Config()) }

// audit records an operation result with the initiating actor and target.
func (d *Daemon) audit(who, action, target, result, details string) {
	d.auditEntry(journal.Entry{Actor: who, Action: action, Target: target, Result: result, Details: details})
}

// auditEntry records an audit event with optional structured evidence.
func (d *Daemon) auditEntry(entry journal.Entry) {
	d.journals[journal.Audit].Add(entry)
}

// onRoute journals each connection and returns the same logical exit for
// traffic counters, without taking d.mu on the routing path.
func (d *Daemon) onRoute(m adapter.InboundContext, rule adapter.Rule, selection stats.RouteSelection) string {
	e := journal.Entry{
		DestinationPort: m.Destination.Port,
		Host:            stats.HostOf(m),
		Client:          m.Source.String(),
		ClientName:      d.clientName(m.Source.Addr),
		Network:         m.Network,
		Outbound:        selection.Leaf,
	}
	if m.Destination.Addr.IsValid() {
		e.IP = m.Destination.Addr.Unmap().String()
	} else if len(m.DestinationAddresses) > 0 {
		e.IP = m.DestinationAddresses[0].Unmap().String()
	}
	cfg := d.live.Load()
	var note string
	var classBases map[string]string
	if meta := d.apply.loadActiveRouteMetadata(); meta != nil {
		if meta.cfg != nil {
			cfg = meta.cfg
		}
		classBases = meta.classBases
		e.Outbound, note = meta.describeExit(cfg, selection)
	}
	if rule != nil {
		e.RuleRaw = rule.String()
	}
	e.Rule = journal.DescribeRuleWithClientClasses(cfg, e.RuleRaw, classBases) + note
	if strings.Contains(e.RuleRaw, "dns-") {
		e.Rule += dnsRouteNote(cfg, d.domainRecords(), e.RuleRaw, e.IP)
	}
	d.journals[journal.Routes].Add(e)
	return e.Outbound
}

// describeExit resolves the logical accounting exit and any selector fallback
// explanation using the metadata from the admitted routing generation.
func (meta *routeMetadata) describeExit(cfg *model.Config, selection stats.RouteSelection) (string, string) {
	outbound := selection.Leaf
	if meta.directLeaves[selection.Leaf] {
		outbound = model.TargetDirect
	}
	if head, known := meta.heads[selection.Routed]; known {
		switch {
		case selection.Routed == selection.Member:
			// No leaf was available from the selector.
			return head, ""
		case head != selection.Member:
			return outbound, " · fallback: «" + connLabel(cfg, head) + "» is unavailable"
		}
	}
	return outbound, ""
}

func connLabel(cfg *model.Config, id string) string {
	if cfg != nil {
		for _, cn := range cfg.Connections {
			if cn.ID == id && cn.Name != "" {
				return cn.Name
			}
		}
	}
	return id
}

// configChanges summarizes configuration differences for the audit journal.
func configChanges(prev, cfg *model.Config) string {
	if prev == nil {
		parts := configChangeSummary{"first start"}
		parts.addLANConsentChanges(model.LAN{}, cfg.LAN)
		return strings.Join(parts, "; ")
	}
	var parts configChangeSummary
	parts.addCollection("connections", len(prev.Connections), len(cfg.Connections), reflect.DeepEqual(prev.Connections, cfg.Connections))
	parts.addCollection("subscriptions", len(prev.Subscriptions), len(cfg.Subscriptions), slices.EqualFunc(prev.Subscriptions, cfg.Subscriptions, model.SameSubscription))
	parts.addCollection("groups", len(prev.Groups), len(cfg.Groups), reflect.DeepEqual(prev.Groups, cfg.Groups))
	parts.addCollection("networks", len(prev.Networks), len(cfg.Networks), reflect.DeepEqual(prev.Networks, cfg.Networks))
	parts.addCollection("devices", len(prev.Clients), len(cfg.Clients), reflect.DeepEqual(prev.Clients, cfg.Clients))
	parts.addIf(prev.NDMSPolicy != cfg.NDMSPolicy || !slices.Equal(prev.NDMSProfiles, cfg.NDMSProfiles), "NDMS policy selection changed")
	parts.addToggle("NDMS subnet inheritance", prev.NDMSInheritUnassigned, cfg.NDMSInheritUnassigned)
	parts.addIf(lanIngressChanged(prev.LAN, cfg.LAN), "LAN interfaces changed")
	parts.addLANConsentChanges(prev.LAN, cfg.LAN)
	parts.addIf(!reflect.DeepEqual(prev.DNS, cfg.DNS), "DNS changed")
	parts.addIf(!reflect.DeepEqual(prev.Intercept, cfg.Intercept), "interception changed")
	parts.addIf(!reflect.DeepEqual(prev.InterceptionBypass, cfg.InterceptionBypass), "interception bypass changed")
	if before, after := prev.Firewall.EffectiveBackend(), cfg.Firewall.EffectiveBackend(); before != after {
		parts = append(parts, fmt.Sprintf("firewall backend: %s → %s", before, after))
	}
	if !reflect.DeepEqual(prev.API.NoTokenFrom, cfg.API.NoTokenFrom) {
		if len(cfg.API.NoTokenFrom) == 0 {
			parts = append(parts, "tokenless login disabled")
		} else {
			parts = append(parts, "tokenless login from "+strings.Join(cfg.API.NoTokenFrom, ", "))
		}
	}
	parts.addIf(!slices.Equal(prev.GeoIP.Databases, cfg.GeoIP.Databases), "country database changed")
	parts.addIf(geoDownloadID(prev) != geoDownloadID(cfg), "IP database download route changed")
	parts.addIf(prev.System.EffectiveLogLevel() != cfg.System.EffectiveLogLevel(), "journal file log level changed")
	if !reflect.DeepEqual(prev.System.MemoryLimitMiB, cfg.System.MemoryLimitMiB) {
		parts = append(parts, memoryLimitChange(prev.System.MemoryLimitMiB, cfg.System.MemoryLimitMiB))
	}
	if len(parts) == 0 {
		return "no changes"
	}
	return strings.Join(parts, "; ")
}

// configChangeSummary collects audit messages in configuration reporting order.
type configChangeSummary []string

func (parts *configChangeSummary) addIf(changed bool, message string) {
	if changed {
		*parts = append(*parts, message)
	}
}

// addCollection reports a size change instead of a content change when both apply.
func (parts *configChangeSummary) addCollection(name string, before, after int, same bool) {
	switch {
	case before != after:
		*parts = append(*parts, fmt.Sprintf("%s: %d → %d", name, before, after))
	case !same:
		*parts = append(*parts, name+" changed")
	}
}

func (parts *configChangeSummary) addToggle(name string, before, after bool) {
	if before == after {
		return
	}
	if after {
		*parts = append(*parts, name+" enabled")
	} else {
		*parts = append(*parts, name+" disabled")
	}
}

// addLANConsentChanges reports only action counts and policy flags, never
// interface names or device-bound confirmation fingerprints.
func (parts *configChangeSummary) addLANConsentChanges(before, after model.LAN) {
	parts.addIf(before.WAN != after.WAN, "primary WAN exclusion changed")
	parts.addIf(!slices.Equal(before.AdditionalWANs, after.AdditionalWANs), "additional WAN exclusions changed")
	parts.addToggle("strict ingress", before.StrictIngress, after.StrictIngress)
	var granted, changed, revoked int
	for name, digest := range after.ConfirmedLANs {
		if old, ok := before.ConfirmedLANs[name]; !ok {
			granted++
		} else if old != digest {
			changed++
		}
	}
	for name := range before.ConfirmedLANs {
		if _, ok := after.ConfirmedLANs[name]; !ok {
			revoked++
		}
	}
	if granted+changed+revoked != 0 {
		*parts = append(*parts, fmt.Sprintf("LAN confirmations: %d granted, %d changed, %d revoked", granted, changed, revoked))
	}
}

func memoryLimitChange(prev, next *model.MemoryLimitMiB) string {
	switch {
	case next == nil:
		return "memory limit cleared"
	case prev == nil:
		return fmt.Sprintf("memory limit: %d MiB", *next)
	default:
		return fmt.Sprintf("memory limit: %d → %d MiB", *prev, *next)
	}
}

// neighborsChange summarizes newly visible and departed devices.
func neighborsChange(old, cur map[string]devices.ARPBinding) string {
	var added, gone []string
	for mac, b := range cur {
		if o, ok := old[mac]; !ok || o.IP != b.IP {
			added = append(added, b.IP.String()+" ("+mac+")")
		}
	}
	for mac, b := range old {
		if _, ok := cur[mac]; !ok {
			gone = append(gone, b.IP.String()+" ("+mac+")")
		}
	}
	var parts []string
	if len(added) > 0 {
		sort.Strings(added)
		parts = append(parts, "added: "+strings.Join(added, ", "))
	}
	if len(gone) > 0 {
		sort.Strings(gone)
		parts = append(parts, "removed: "+strings.Join(gone, ", "))
	}
	if len(parts) == 0 {
		return ""
	}
	parts = append(parts, fmt.Sprintf("online: %d", len(cur)))
	return strings.Join(parts, "; ")
}
