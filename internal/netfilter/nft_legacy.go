package netfilter

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// CheckNFTLegacyJumps finds nft-backed legacy interception still reachable
// from a base hook. Empty or disconnected legacy chains do not intercept.
// It is only a read-only safeguard; it cannot inspect iptables-legacy state.
func (f *Firewall) CheckNFTLegacyJumps(ctx context.Context) error {
	tables, err := f.nftInventory(ctx)
	if err != nil {
		return err
	}
	for _, name := range []string{"nat", "mangle", "filter"} {
		table, present := tables[nftTableID{"ip", name}]
		if !present {
			continue
		}
		objects, err := f.nftObjects(ctx, "-s", "list", "table", "ip", name)
		if err == nil {
			err = verifyNFTLegacyDetached(table, objects)
		}
		if err != nil {
			return fmt.Errorf("inspect legacy interception in nft table ip %s: %w", name, err)
		}
	}
	return nil
}

// nftLegacyGraph indexes one table dump before interpreting any reachable rule.
type nftLegacyGraph struct {
	table      nftLiveTable
	foundTable bool
	chains     map[string]bool
	rules      map[string][]nftExpr
	maps       map[string][]any
	roots      []string
}

// verifyNFTLegacyDetached rejects incomplete table observations before checking
// for legacy interception reachable from a base hook.
func verifyNFTLegacyDetached(table nftLiveTable, objects []map[string]json.RawMessage) error {
	g := nftLegacyGraph{
		table:  table,
		chains: map[string]bool{},
		rules:  map[string][]nftExpr{},
		maps:   map[string][]any{},
	}
	for _, obj := range objects {
		if err := g.readObject(obj); err != nil {
			return err
		}
	}
	if !g.foundTable {
		return fmt.Errorf("%w: legacy table missing from its dump", errNFTUnsupportedOutput)
	}
	for chain := range g.rules {
		if !g.chains[chain] {
			return fmt.Errorf("%w: legacy rule has no chain", errNFTUnsupportedOutput)
		}
	}
	return g.checkReachable()
}

// readObject validates the object kinds used by the legacy reachability check.
func (g *nftLegacyGraph) readObject(obj map[string]json.RawMessage) error {
	switch {
	case obj["table"] != nil:
		return g.readTable(obj["table"])
	case obj["chain"] != nil:
		return g.readChain(obj["chain"])
	case obj["rule"] != nil:
		return g.readRule(obj["rule"])
	case obj["map"] != nil:
		return g.readMap(obj["map"])
	}
	return nil
}

func (g *nftLegacyGraph) belongsToTable(family, name string) bool {
	return nftTableID{family, name} == nftTableID{"ip", g.table.Name}
}

func (g *nftLegacyGraph) readTable(raw json.RawMessage) error {
	var got nftLiveTable
	err := json.Unmarshal(raw, &got)
	if err != nil || g.foundTable || !g.belongsToTable(got.Family, got.Name) || got.Handle == 0 || got.Handle != g.table.Handle {
		return fmt.Errorf("%w: invalid legacy table identity", errNFTUnsupportedOutput)
	}
	g.foundTable = true
	return nil
}

func (g *nftLegacyGraph) readChain(raw json.RawMessage) error {
	var c nftLiveChain
	err := json.Unmarshal(raw, &c)
	if err != nil || !g.belongsToTable(c.Family, c.Table) || c.Name == "" || g.chains[c.Name] {
		return fmt.Errorf("%w: invalid legacy chain", errNFTUnsupportedOutput)
	}
	g.chains[c.Name] = true
	if c.Hook != "" {
		g.roots = append(g.roots, c.Name)
	}
	return nil
}

func (g *nftLegacyGraph) readRule(raw json.RawMessage) error {
	var rule struct {
		Family, Table, Chain string
		Expr                 []nftExpr
	}
	err := json.Unmarshal(raw, &rule)
	if err != nil || !g.belongsToTable(rule.Family, rule.Table) || rule.Chain == "" || len(rule.Expr) == 0 {
		return fmt.Errorf("%w: invalid legacy rule", errNFTUnsupportedOutput)
	}
	g.rules[rule.Chain] = append(g.rules[rule.Chain], rule.Expr...)
	return nil
}

func (g *nftLegacyGraph) readMap(raw json.RawMessage) error {
	var m struct {
		Family, Table, Name, Map string
		Elem                     []any
	}
	err := json.Unmarshal(raw, &m)
	if err != nil || !g.belongsToTable(m.Family, m.Table) || m.Name == "" {
		return fmt.Errorf("%w: invalid legacy map", errNFTUnsupportedOutput)
	}
	if m.Map == "verdict" {
		g.maps[m.Name] = m.Elem
	}
	return nil
}

// checkReachable follows possible chain transitions rather than packet matches.
// Use the roots as a stack to preserve which diagnostic is reported first.
func (g *nftLegacyGraph) checkReachable() error {
	pending := g.roots
	seen := map[string]bool{}
	for len(pending) != 0 {
		name := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if seen[name] {
			continue
		}
		seen[name] = true
		for _, expr := range g.rules[name] {
			targets, err := nftLegacyTargets(expr, g.maps)
			if err != nil {
				return err
			}
			for _, target := range targets {
				if strings.HasPrefix(target, "KEENPROXY_") {
					return fmt.Errorf("legacy interception chain %s is reachable from a base hook", target)
				}
				if !g.chains[target] {
					return fmt.Errorf("%w: legacy verdict target has no chain", errNFTUnsupportedOutput)
				}
				pending = append(pending, target)
			}
		}
	}
	return nil
}

func nftLegacyTargets(expr nftExpr, maps map[string][]any) ([]string, error) {
	if len(expr) != 1 {
		return nil, fmt.Errorf("%w: invalid legacy expression", errNFTUnsupportedOutput)
	}
	for name, raw := range expr {
		switch name {
		case "jump", "goto":
			v, _ := raw.(nftExpr)
			target, ok := v["target"].(string)
			if !ok || target == "" {
				return nil, fmt.Errorf("%w: invalid legacy %s target", errNFTUnsupportedOutput, name)
			}
			return []string{target}, nil
		case "vmap":
			return nftLegacyMapTargets(raw, maps)
		}
	}
	return nil, nil
}

// nftLegacyMapElements resolves both named and inline verdict maps. A declared
// map with no elements is distinct from a missing map.
func nftLegacyMapElements(raw any, maps map[string][]any) ([]any, bool) {
	v, _ := raw.(nftExpr)
	switch data := v["data"].(type) {
	case string:
		if name, named := strings.CutPrefix(data, "@"); named {
			elems, ok := maps[name]
			return elems, ok
		}
	case nftExpr:
		elems, ok := data["set"].([]any)
		return elems, ok
	}
	return nil, false
}

// nftLegacyMapTargets decodes the whole map before its targets are visited.
func nftLegacyMapTargets(raw any, maps map[string][]any) ([]string, error) {
	elems, ok := nftLegacyMapElements(raw, maps)
	if !ok {
		return nil, fmt.Errorf("%w: invalid legacy verdict map reference", errNFTUnsupportedOutput)
	}
	var targets []string
	for _, elem := range elems {
		// In JSON, a map element is a key/value pair. The value is a verdict.
		pair, _ := elem.([]any)
		if len(pair) != 2 {
			return nil, fmt.Errorf("%w: invalid legacy verdict map element", errNFTUnsupportedOutput)
		}
		verdict, _ := pair[1].(nftExpr)
		if _, nested := verdict["vmap"]; nested {
			return nil, fmt.Errorf("%w: invalid nested legacy verdict map", errNFTUnsupportedOutput)
		}
		next, err := nftLegacyTargets(verdict, nil)
		if err != nil {
			return nil, err
		}
		targets = append(targets, next...)
	}
	return targets, nil
}
