// Package wanroles supplies optional Keenetic uplink exclusions to kernel
// ingress checks. A missing exclusion is not evidence that a link is safe.
package wanroles

import (
	"context"
	"net"
	"net/netip"
	"slices"
)

// View holds additional exclusions and optional display labels by Linux name.
type View struct {
	Protected map[string]string
	Labels    map[string]string
}

func inventoryView(ctx context.Context, links []net.Interface, raw []byte, query func(context.Context, string) []byte,
	addresses func(context.Context) map[int][]netip.Addr) View {
	records := parseInterfaces(raw)
	var local map[int][]netip.Addr
	needAddresses := slices.ContainsFunc(records, func(r interfaceRecord) bool { return len(r.addrs) != 0 })
	if needAddresses {
		local = addresses(ctx)
	}
	var egress []string
	if query != nil && ctx.Err() == nil {
		egress = parsePolicyEgress(query(ctx, showPolicy))
	}
	return matchInventory(links, records, local, egress, !needAddresses || local != nil)
}

const (
	ambiguousIdentity = "conflicting Keenetic interface identity"
	policyEgress      = "Keenetic policy egress"
)

type roleNode struct {
	neighbors []int
	reason    string
}

// matchInventory connects firmware records to every plausible Linux identity.
// Role or collision evidence can only exclude nodes, including bridge members
// and their master. It cannot turn a Linux routing conflict into ingress.
func matchInventory(links []net.Interface, records []interfaceRecord, local map[int][]netip.Addr, policy []string, labelsKnown bool) View {
	if len(records) == 0 && len(policy) == 0 {
		return View{}
	}
	nodes := make([]roleNode, len(records)+len(links))
	linuxNames := make(map[string]int, len(links))
	linuxByAddr := make(map[netip.Addr][]int)
	for i, link := range links {
		node := len(records) + i
		linuxNames[link.Name] = node
		for _, addr := range local[link.Index] {
			linuxByAddr[addr] = append(linuxByAddr[addr], node)
		}
	}

	refs := make(map[string]int)
	recordByAddr := make(map[netip.Addr]int)
	recordByLink := make(map[int]int)
	matches := make([]int, len(records))
	for i, record := range records {
		nodes[i].reason = record.reason
		names := make(map[int]struct{})
		matches[i] = -1
		for _, ref := range record.refs {
			claim(nodes, refs, ref, i)
		}
		for _, addr := range record.addrs {
			claim(nodes, recordByAddr, addr, i)
			for _, node := range linuxByAddr[addr] {
				names[node] = struct{}{}
			}
		}
		var system string
		for _, name := range record.systems {
			if node, ok := linuxNames[name]; ok {
				names[node] = struct{}{}
			}
			if system != "" && system != name {
				nodes[i].reason = ambiguousIdentity
			}
			system = name
		}
		if record.conflicting || len(names) > 1 {
			nodes[i].reason = ambiguousIdentity
		}
		for node := range names {
			if system != "" && system != links[node-len(records)].Name {
				nodes[i].reason = ambiguousIdentity
			}
			if len(names) == 1 {
				matches[i] = node
			}
			claim(nodes, recordByLink, node, i)
			connect(nodes, i, node)
		}
	}

	for i, record := range records {
		for _, member := range record.members {
			if node, ok := refs[member]; ok {
				connect(nodes, i, node)
			}
			if node, ok := linuxNames[member]; ok {
				connect(nodes, i, node)
			}
		}
	}
	for _, egress := range policy {
		markPolicy(nodes, refs, egress)
		markPolicy(nodes, linuxNames, egress)
	}

	var out View
	if labelsKnown {
		for i, record := range records {
			node := matches[i]
			if record.label == "" || record.labelConflict || nodes[i].reason == ambiguousIdentity || node < 0 {
				continue
			}
			if out.Labels == nil {
				out.Labels = make(map[string]string)
			}
			out.Labels[links[node-len(records)].Name] = record.label
		}
	}

	queue := make([]int, 0)
	for i, node := range nodes {
		if node.reason != "" {
			queue = append(queue, i)
		}
	}
	for i := 0; i < len(queue); i++ {
		node := nodes[queue[i]]
		for _, neighbor := range node.neighbors {
			if nodes[neighbor].reason == "" {
				nodes[neighbor].reason = node.reason
				queue = append(queue, neighbor)
			}
		}
	}
	for i, link := range links {
		if reason := nodes[len(records)+i].reason; reason != "" {
			if out.Protected == nil {
				out.Protected = make(map[string]string)
			}
			out.Protected[link.Name] = reason
		}
	}
	return out
}

// A duplicate identity keeps both possible owners in the exclusion graph.
func claim[K comparable](nodes []roleNode, owners map[K]int, key K, owner int) {
	first, exists := owners[key]
	if !exists {
		owners[key] = owner
	} else if first != owner {
		nodes[first].reason = ambiguousIdentity
		nodes[owner].reason = ambiguousIdentity
		connect(nodes, first, owner)
	}
}

func connect(nodes []roleNode, a, b int) {
	if a != b {
		nodes[a].neighbors = append(nodes[a].neighbors, b)
		nodes[b].neighbors = append(nodes[b].neighbors, a)
	}
}

func markPolicy(nodes []roleNode, names map[string]int, name string) {
	if node, ok := names[name]; ok && nodes[node].reason == "" {
		nodes[node].reason = policyEgress
	}
}
