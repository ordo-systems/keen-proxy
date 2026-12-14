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

// verifyNFTLegacyDetached follows the possible chain transitions, not individual
// packet matches. A legacy target on any reachable path is unsafe to ignore.
func verifyNFTLegacyDetached(table nftLiveTable, objects []map[string]json.RawMessage) error {
	chains := map[string]bool{}
	rules := map[string][]nftExpr{}
	maps := map[string][]any{}
	var roots []string
	foundTable := false
	for _, obj := range objects {
		switch {
		case obj["table"] != nil:
			var got nftLiveTable
			err := json.Unmarshal(obj["table"], &got)
			if err != nil || foundTable || got.Family != "ip" || got.Name != table.Name || got.Handle == 0 || got.Handle != table.Handle {
				return fmt.Errorf("%w: invalid legacy table identity", errNFTUnsupportedOutput)
			}
			foundTable = true
		case obj["chain"] != nil:
			var c nftLiveChain
			err := json.Unmarshal(obj["chain"], &c)
			if err != nil || c.Family != "ip" || c.Table != table.Name || c.Name == "" || chains[c.Name] {
				return fmt.Errorf("%w: invalid legacy chain", errNFTUnsupportedOutput)
			}
			chains[c.Name] = true
			if c.Hook != "" {
				roots = append(roots, c.Name)
			}
		case obj["rule"] != nil:
			var rule struct {
				Family, Table, Chain string
				Expr                 []nftExpr
			}
			err := json.Unmarshal(obj["rule"], &rule)
			if err != nil || rule.Family != "ip" || rule.Table != table.Name || rule.Chain == "" || len(rule.Expr) == 0 {
				return fmt.Errorf("%w: invalid legacy rule", errNFTUnsupportedOutput)
			}
			rules[rule.Chain] = append(rules[rule.Chain], rule.Expr...)
		case obj["map"] != nil:
			var m struct {
				Family, Table, Name, Map string
				Elem                     []any
			}
			err := json.Unmarshal(obj["map"], &m)
			if err != nil || m.Family != "ip" || m.Table != table.Name || m.Name == "" {
				return fmt.Errorf("%w: invalid legacy map", errNFTUnsupportedOutput)
			}
			if m.Map == "verdict" {
				maps[m.Name] = m.Elem
			}
		}
	}
	if !foundTable {
		return fmt.Errorf("%w: legacy table missing from its dump", errNFTUnsupportedOutput)
	}
	for chain := range rules {
		if !chains[chain] {
			return fmt.Errorf("%w: legacy rule has no chain", errNFTUnsupportedOutput)
		}
	}
	seen := map[string]bool{}
	for len(roots) != 0 {
		name := roots[len(roots)-1]
		roots = roots[:len(roots)-1]
		if seen[name] {
			continue
		}
		seen[name] = true
		for _, expr := range rules[name] {
			targets, err := nftLegacyTargets(expr, maps)
			if err != nil {
				return err
			}
			for _, target := range targets {
				if strings.HasPrefix(target, "KEENPROXY_") {
					return fmt.Errorf("legacy interception chain %s is reachable from a base hook", target)
				}
				if !chains[target] {
					return fmt.Errorf("%w: legacy verdict target has no chain", errNFTUnsupportedOutput)
				}
				roots = append(roots, target)
			}
		}
	}
	return nil
}

func nftLegacyTargets(expr nftExpr, maps map[string][]any) ([]string, error) {
	if len(expr) != 1 {
		return nil, fmt.Errorf("%w: invalid legacy expression", errNFTUnsupportedOutput)
	}
	for _, name := range []string{"jump", "goto"} {
		if verdict, present := expr[name]; present {
			v, _ := verdict.(nftExpr)
			target, ok := v["target"].(string)
			if !ok || target == "" {
				return nil, fmt.Errorf("%w: invalid legacy %s target", errNFTUnsupportedOutput, name)
			}
			return []string{target}, nil
		}
	}
	vmap, present := expr["vmap"]
	if !present {
		return nil, nil
	}
	v, _ := vmap.(nftExpr)
	var elems []any
	var ok bool
	switch data := v["data"].(type) {
	case string:
		if name, named := strings.CutPrefix(data, "@"); named {
			elems, ok = maps[name]
		}
	case nftExpr:
		elems, ok = data["set"].([]any)
	}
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
