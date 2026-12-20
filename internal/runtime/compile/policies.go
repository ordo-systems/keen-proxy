package compile

import (
	"iter"
	"net"
	"net/netip"
	"slices"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

// policies resolves client inheritance, populates firewall sources and
// exclusions, and returns the client and network rules for the engine.
func policies(in Input, plan *netfilter.Plan, splitClasses map[string]string) (clients, networks []policy) {
	c := in.Config
	for _, n := range c.Networks {
		p, _ := netip.ParsePrefix(n.CIDR)
		networks = append(networks, policy{source: p.Masked(), mode: n.Mode, target: n.Target, directSource: n.DirectSource()})
	}
	sources := newPolicySources(in, plan)
	for cl, class := range routingClients(in, splitClasses) {
		source, ok := sources.resolveAddress(cl)
		if !ok {
			continue
		}
		i := slices.IndexFunc(networks, func(p policy) bool { return p.source.Contains(source.ip) })
		var network *model.Network
		if i >= 0 {
			network = &c.Networks[i]
		}
		pol, ok := resolveClientPolicy(cl, class, network)
		if !ok {
			continue
		}
		pol.source = netip.PrefixFrom(source.ip, source.ip.BitLen())
		if interceptsSource(pol.mode) && pol.directSource == (model.DirectSource{}) &&
			(cl.DirectSourceIPv4 == "system" || cl.DirectSourceIPv6 == "system") {
			pol.systemOverrideNetwork = i + 1
		}
		sources.addClient(pol, source)
	}
	return sources.finish(networks), networks
}

func interceptsSource(mode model.Mode) bool {
	return mode == model.ModeSplit || mode == model.ModeFull
}

// clientPolicySource distinguishes static addresses from learned addresses.
// Only multi-LAN learned sources carry ingress bindings.
type clientPolicySource struct {
	ip       netip.Addr
	bindings []devices.ARPBinding
	pinned   bool
}

// policySources collects client policies and firewall sources. Off candidates
// are finalized only after all participating sources and pins are known.
type policySources struct {
	plan           *netfilter.Plan
	neighbors      devices.Neighbors
	multiLAN       bool
	allowedIngress map[string]bool
	owners         map[netip.Addr]string

	clients         []policy
	off             []excludedPolicy
	aliasExclusions []devices.ARPBinding
	activePinned    map[netip.Addr]bool
	scoped          scopeClientSources
}

func newPolicySources(in Input, plan *netfilter.Plan) policySources {
	s := policySources{
		plan: plan, neighbors: in.Neighbors,
		multiLAN:       len(in.Config.LAN.AdditionalInterfaces) != 0,
		allowedIngress: make(map[string]bool, len(plan.Interfaces)),
	}
	for _, name := range plan.Interfaces {
		s.allowedIngress[name] = true
	}
	if len(in.Config.Clients) != 0 || len(in.NDMSMembers) != 0 {
		switch {
		case s.multiLAN:
			s.owners = devices.IPv4Owners(s.neighbors)
		case len(s.neighbors.Aliases) != 0:
			s.owners = devices.IPv4OwnersWithAliases(s.neighbors)
		}
	}
	return s
}

// resolveAddress handles learned Off as an ingress exception before resolving
// any address-wide policy; another ingress can host a different MAC at that IP.
func (s *policySources) resolveAddress(cl model.Client) (clientPolicySource, bool) {
	if cl.IP != "" {
		ip, err := netip.ParseAddr(cl.IP)
		return clientPolicySource{ip: ip, pinned: true}, err == nil
	}
	mac, err := net.ParseMAC(cl.MAC)
	if err != nil {
		return clientPolicySource{}, false
	}
	key := mac.String()
	if s.multiLAN {
		return s.resolveMultiLANAddress(key, cl.Mode)
	}

	// In single LAN the last row keeps its legacy address-wide policy.
	// Additional addresses are bypass candidates only for explicit Off.
	binding, ok := s.neighbors.Unique[key]
	if cl.Mode == model.ModeOff {
		for _, b := range s.neighbors.Aliases[key] {
			if s.allowedIngress[b.Interface] && s.owners[b.IP] == key {
				s.aliasExclusions = append(s.aliasExclusions, b)
			}
		}
	}
	return clientPolicySource{ip: binding.IP}, ok
}

// resolveMultiLANAddress lets learned Off exempt observed ingress pairs even
// when there is no unique address for address-wide client policy.
func (s *policySources) resolveMultiLANAddress(key string, mode model.Mode) (clientPolicySource, bool) {
	binding, ok := s.neighbors.Unique[key]
	bindings := s.neighbors.Multiple[key]
	if len(bindings) == 0 && ok {
		bindings = []devices.ARPBinding{binding}
	}
	if mode == model.ModeOff {
		for _, b := range bindings {
			s.excludeIngress(b)
		}
		return clientPolicySource{}, false
	}
	// The engine cannot disambiguate policies for different MACs at one IP.
	return clientPolicySource{ip: binding.IP, bindings: bindings}, ok && s.owners[binding.IP] == key
}

func (s *policySources) excludeIngress(b devices.ARPBinding) {
	if !s.allowedIngress[b.Interface] {
		return
	}
	s.plan.ExcludedIngress = append(s.plan.ExcludedIngress, netfilter.IngressSource(b))
	if scope := s.plan.OpenWrtScope; scope != nil && b.Interface == scope.Ingress {
		s.scoped.add(b.IP, model.ModeOff)
	}
}

func (s *policySources) addClient(p policy, source clientPolicySource) {
	if scope := s.plan.OpenWrtScope; scope != nil &&
		(len(source.bindings) == 0 || slices.Contains(source.bindings, devices.ARPBinding{IP: source.ip, Interface: scope.Ingress})) {
		s.scoped.add(source.ip, p.mode)
	}
	if p.mode == model.ModeOff {
		s.off = append(s.off, excludedPolicy{p, source.pinned})
		return
	}
	s.clients = append(s.clients, p)
	if interceptsSource(p.mode) {
		s.addInterceptSource(p.source, source)
	}
}

// addInterceptSource projects positive clients into ordinary firewall sources.
// In single LAN an active pin also takes priority over a learned Off alias.
func (s *policySources) addInterceptSource(prefix netip.Prefix, source clientPolicySource) {
	if source.pinned && !s.multiLAN && len(s.neighbors.Aliases) != 0 {
		if s.activePinned == nil {
			s.activePinned = make(map[netip.Addr]bool)
		}
		s.activePinned[source.ip] = true
	}
	if len(source.bindings) == 0 {
		s.plan.Sources = append(s.plan.Sources, prefix)
		return
	}
	// Multi-LAN learned positives intercept only on their observed ingress.
	for _, b := range source.bindings {
		if s.allowedIngress[b.Interface] {
			s.plan.SourcesIngress = append(s.plan.SourcesIngress, netfilter.IngressSource(b))
		}
	}
}

func (s *policySources) finish(networks []policy) []policy {
	plan := s.plan
	for _, p := range networks {
		if interceptsSource(p.mode) {
			plan.Sources = append(plan.Sources, p.source)
		}
	}
	// The kernel matches the union of participating sources. Pinned Off
	// also excludes a learned host even when no active subnet covers it.
	for _, off := range s.off {
		addr := off.source.Addr()
		if s.hasGlobalSource(addr) ||
			(off.pinned && slices.ContainsFunc(plan.SourcesIngress, func(source netfilter.IngressSource) bool { return source.IP == addr })) {
			plan.Excluded = append(plan.Excluded, addr)
			s.clients = append(s.clients, off.policy)
		}
	}
	for _, alias := range s.aliasExclusions {
		if !s.activePinned[alias.IP] {
			s.excludeIngress(alias)
		}
	}
	// Learned positives are suppressed on duplicate addresses, so only global
	// sources can overlap a learned Off client.
	plan.ExcludedIngress = slices.DeleteFunc(plan.ExcludedIngress, func(source netfilter.IngressSource) bool {
		return !s.allowedIngress[source.Interface] || !s.hasGlobalSource(source.IP)
	})
	if plan.OpenWrtScope != nil {
		plan.OpenWrtScope.ExcludedSources = s.scoped.exclusions(networks)
	}
	return s.clients
}

func (s *policySources) hasGlobalSource(ip netip.Addr) bool {
	return slices.ContainsFunc(s.plan.Sources, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// resolveClientPolicy keeps source family inheritance independent of routing
// mode and target inheritance.
func resolveClientPolicy(cl model.Client, class string, network *model.Network) (policy, bool) {
	p := policy{mode: cl.Mode, target: cl.Target, class: class}
	if network == nil {
		p.directSource = cl.DirectSource(model.Network{})
		return p, p.mode != model.ModeInherit
	}
	if p.mode == model.ModeInherit {
		p.mode = network.Mode
	}
	if p.target == "" {
		p.target = network.Target
	}
	p.directSource = cl.DirectSource(*network)
	return p, true
}

// routingClients streams the two sources through the same address rules
// without modifying or copying the persisted client list.
func routingClients(in Input, splitClasses map[string]string) iter.Seq2[model.Client, string] {
	return func(yield func(model.Client, string) bool) {
		hasOverlay := len(in.NDMSMembers) != 0
		var persisted map[string]bool
		if hasOverlay && len(in.Config.Clients) != 0 {
			persisted = make(map[string]bool, len(in.Config.Clients))
		}
		for _, cl := range in.Config.Clients {
			class := ""
			if persisted != nil {
				cl, class = routePersistedClient(cl, persisted, in.NDMSMembers, splitClasses)
			}
			if !yield(cl, class) {
				return
			}
		}
		if !hasOverlay {
			return
		}
		for _, mac := range boundOverlayMACs(in, persisted) {
			class := splitClasses[in.NDMSMembers[mac]]
			if !yield(model.Client{MAC: mac, Mode: ndmsOverlayMode(class)}, class) {
				return
			}
		}
	}
}

// routePersistedClient reserves the MAC for the persisted row. Only identity
// rows without an explicit mode or target delegate routing to the overlay.
func routePersistedClient(cl model.Client, persisted map[string]bool, members, splitClasses map[string]string) (model.Client, string) {
	mac, err := net.ParseMAC(cl.MAC)
	if err != nil {
		return cl, ""
	}
	key := mac.String()
	persisted[key] = true
	if cl.Mode != model.ModeInherit || cl.Target != "" {
		return cl, ""
	}
	profile, known := members[key]
	if !known {
		return cl, ""
	}
	class := splitClasses[profile]
	cl.Mode = ndmsOverlayMode(class)
	return cl, class
}

// boundOverlayMACs sorts only currently bound MACs without a persisted row:
// NDMS does not supply addresses, and offline hosts must not grow the plan.
func boundOverlayMACs(in Input, persisted map[string]bool) []string {
	overlayOnly := func(mac string) bool {
		_, known := in.NDMSMembers[mac]
		return known && !persisted[mac]
	}
	var bound []string
	for mac := range in.Neighbors.Unique {
		if overlayOnly(mac) {
			bound = append(bound, mac)
		}
	}
	for mac, bindings := range in.Neighbors.Multiple {
		if _, unique := in.Neighbors.Unique[mac]; !unique && len(bindings) != 0 && overlayOnly(mac) {
			bound = append(bound, mac)
		}
	}
	slices.Sort(bound)
	return bound
}

func ndmsOverlayMode(class string) model.Mode {
	if class != "" {
		return model.ModeSplit
	}
	return model.ModeOff
}
