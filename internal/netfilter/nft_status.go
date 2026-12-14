package netfilter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

var errNFTUnsupportedOutput = errors.New("unrecognized nft JSON")

// NFTStatus checks the owned table and every required hook's ordered rule
// expressions. An absent table or known drift is reported as inactive hooks;
// an inspection failure leaves the live state unknown.
func (f *Firewall) NFTStatus(ctx context.Context, p Plan) (bool, map[string]bool, error) {
	return f.nftStatus(ctx, p, true)
}

// NFTHookStatus verifies the installed hook structure and DNS rules without
// comparing application rules that depend on the daemon's neighbor snapshot.
// The daemon uses NFTStatus with its accepted plan for exact drift detection.
func (f *Firewall) NFTHookStatus(ctx context.Context, p Plan) (bool, map[string]bool, error) {
	return f.nftStatus(ctx, p, false)
}

func (f *Firewall) nftStatus(ctx context.Context, p Plan, exact bool) (bool, map[string]bool, error) {
	want, err := p.nftChains()
	if err != nil {
		return false, nil, err
	}
	hooks := make(map[string]bool, len(want))
	for _, c := range want {
		hooks[c.name] = false
	}
	tables, err := f.nftInventory(ctx)
	if err != nil {
		return false, hooks, err
	}
	table, present := tables[nativeNFTID]
	if err := tables.requireScopeAbsent(); err != nil {
		return present, hooks, err
	}
	if !present {
		return false, hooks, nil
	}
	if err := f.checkNFTOwnership(ctx, table); err != nil {
		return false, hooks, err
	}
	if _, fw4 := tables[nftTableID{"inet", "fw4"}]; !fw4 {
		return true, hooks, nil
	}
	// Without -S nft leaves ports numeric while preserving symbolic protocol
	// values. -s discards runtime counter values, not rule expressions.
	objects, err := f.nftObjects(ctx, "-s", "list", "table", "ip", nativeNFTTable)
	if err != nil {
		return true, hooks, fmt.Errorf("inspect nftables firewall: %w", err)
	}
	live, err := readNFTLiveHooks(objects, table.Handle)
	if err != nil {
		return true, hooks, err
	}
	if live.unexpected {
		return true, hooks, nil
	}
	for _, c := range want {
		if got, ok := live.chains[c.name]; !ok || !got.matches(c) {
			continue
		}
		if !exact && c.neighborDependent {
			hooks[c.name] = true
			continue
		}
		ok, err := nftRulesMatch(c.rules, live.rules[c.name])
		if err != nil {
			return true, hooks, err
		}
		hooks[c.name] = ok
	}
	for name := range live.chains {
		// A known hook with the wrong attributes is already marked inactive.
		// Unexpected chains may intercept independently of every known hook.
		if _, required := hooks[name]; !required {
			for name := range hooks {
				hooks[name] = false
			}
			break
		}
	}
	return true, hooks, nil
}

type nftLiveChain struct {
	Family, Table, Name, Type, Hook, Policy string
	Prio                                    *int
}

func (c nftLiveChain) matches(want nftChain) bool {
	return c.Type == want.kind && c.Hook == want.hook && c.Prio != nil && *c.Prio == want.priority && c.Policy == nftHookPolicy
}

type nftLiveHooks struct {
	chains     map[string]nftLiveChain
	rules      map[string][][]nftExpr
	unexpected bool // inactive table or additional objects outside the rendered program
}

// readNFTLiveHooks requires a coherent snapshot of the same ownership-checked
// table. Rule order is significant within each chain; object order is not.
func readNFTLiveHooks(objects []map[string]json.RawMessage, handle uint64) (nftLiveHooks, error) {
	live := nftLiveHooks{chains: map[string]nftLiveChain{}, rules: map[string][][]nftExpr{}}
	found := false
	validTable := func(family, table string) bool { return family == "ip" && table == nativeNFTTable }
	for _, o := range objects {
		switch {
		case o["metainfo"] != nil:
			continue
		case o["table"] != nil:
			var table nftLiveTable
			err := json.Unmarshal(o["table"], &table)
			if err != nil || found || !validTable(table.Family, table.Name) || table.Handle != handle {
				return live, fmt.Errorf("%w: managed table identity changed or is missing", errNFTUnsupportedOutput)
			}
			if table.Comment != nil && *table.Comment != nativeNFTComment {
				return live, ErrNFTForeignTable
			}
			found = true
			switch string(table.Flags) {
			case "", "null", "[]":
			default:
				// Dormant tables retain their hook definitions but evaluate no rules.
				live.unexpected = true
			}
		case o["chain"] != nil:
			var chain nftLiveChain
			err := json.Unmarshal(o["chain"], &chain)
			if err != nil || !validTable(chain.Family, chain.Table) || chain.Name == "" || live.chains[chain.Name].Name != "" {
				return live, fmt.Errorf("%w: invalid managed chain", errNFTUnsupportedOutput)
			}
			live.chains[chain.Name] = chain
		case o["rule"] != nil:
			var rule struct {
				Family, Table, Chain string
				Expr                 []nftExpr
			}
			err := json.Unmarshal(o["rule"], &rule)
			if err != nil || !validTable(rule.Family, rule.Table) || rule.Chain == "" || len(rule.Expr) == 0 {
				return live, fmt.Errorf("%w: invalid managed rule", errNFTUnsupportedOutput)
			}
			for _, expr := range rule.Expr {
				if len(expr) != 1 {
					return live, fmt.Errorf("%w: invalid managed rule expression", errNFTUnsupportedOutput)
				}
			}
			live.rules[rule.Chain] = append(live.rules[rule.Chain], rule.Expr)
		default:
			live.unexpected = true
		}
	}
	if !found {
		return live, fmt.Errorf("%w: missing managed table", errNFTUnsupportedOutput)
	}
	for name := range live.rules {
		if _, ok := live.chains[name]; !ok {
			return live, fmt.Errorf("%w: rule has no managed chain", errNFTUnsupportedOutput)
		}
	}
	return live, nil
}

func (f *Firewall) checkNFT(ctx context.Context, p Plan) *CheckFailure {
	present, hooks, err := f.NFTStatus(ctx, p)
	failure := &CheckFailure{Table: "ip " + nativeNFTTable, ExitCode: -1}
	if err != nil {
		failure.ExitCode, failure.Reason = jumpCommandStatus(ctx, err)
		switch {
		case errors.Is(err, errNFTUnsupportedOutput):
			failure.Reason = "nft_output_unsupported"
		case errors.Is(err, ErrNFTForeignTable):
			failure.Reason = "nft_foreign_table"
		}
		failure.Error = err.Error()
		return failure
	}
	if !present {
		failure.Reason = "missing_table"
		return failure
	}
	var missing []string
	for name, ok := range hooks {
		if !ok {
			missing = append(missing, name)
		}
	}
	if len(missing) != 0 {
		slices.Sort(missing)
		failure.Chain = missing[0]
		failure.Reason = "nft_hook_drift"
		return failure
	}
	return nil
}
