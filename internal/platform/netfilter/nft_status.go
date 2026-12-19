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
	if err := tables.requireScopeAbsent(); err != nil || !present {
		return present, hooks, err
	}
	if err := f.checkNFTOwnership(ctx, table); err != nil {
		return false, hooks, err
	}
	if _, fw4 := tables[nftTableID{"inet", "fw4"}]; !fw4 {
		return true, hooks, nil
	}
	return true, hooks, f.inspectNFTHookStatus(ctx, table.Handle, want, hooks, exact)
}

// Inspect the same owned table and update the status of its required hooks.
func (f *Firewall) inspectNFTHookStatus(ctx context.Context, handle uint64, want []nftChain, hooks map[string]bool, exact bool) error {
	// Without -S nft leaves ports numeric while preserving symbolic protocol
	// values. -s discards runtime counter values, not rule expressions.
	objects, err := f.nftObjects(ctx, "-s", "list", "table", "ip", nativeNFTTable)
	if err != nil {
		return fmt.Errorf("inspect nftables firewall: %w", err)
	}
	live, err := readNFTLiveHooks(objects, handle)
	if err != nil || live.unexpected {
		return err
	}
	return live.markActive(want, hooks, exact)
}

// Compare required hooks in rendered order, retaining prior results on error.
func (live nftLiveHooks) markActive(want []nftChain, hooks map[string]bool, exact bool) error {
	found := 0
	for _, c := range want {
		got, ok := live.chains[c.name]
		if !ok {
			continue
		}
		found++
		if !got.matches(c) {
			continue
		}
		if !exact && c.neighborDependent {
			hooks[c.name] = true
			continue
		}
		active, err := nftRulesMatch(c.rules, live.rules[c.name])
		if err != nil {
			return err
		}
		hooks[c.name] = active
	}
	// Unexpected chains may intercept independently of every required hook.
	if len(live.chains) > found {
		for name := range hooks {
			hooks[name] = false
		}
	}
	return nil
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
	for _, o := range objects {
		var err error
		switch {
		case o["metainfo"] != nil:
			continue
		case o["table"] != nil:
			err = live.observeTable(o["table"], handle, found)
			found = true
		case o["chain"] != nil:
			err = live.observeChain(o["chain"])
		case o["rule"] != nil:
			err = live.observeRule(o["rule"])
		default:
			live.unexpected = true
		}
		if err != nil {
			return live, err
		}
	}
	return live, live.validateComplete(found)
}

func (live *nftLiveHooks) observeTable(raw json.RawMessage, handle uint64, found bool) error {
	var table nftLiveTable
	if err := json.Unmarshal(raw, &table); err != nil || found || (nftTableID{table.Family, table.Name}) != nativeNFTID || table.Handle != handle {
		return fmt.Errorf("%w: managed table identity changed or is missing", errNFTUnsupportedOutput)
	}
	if table.Comment != nil && *table.Comment != nativeNFTComment {
		return ErrNFTForeignTable
	}
	switch string(table.Flags) {
	case "", "null", "[]":
	default:
		// Dormant tables retain their hook definitions but evaluate no rules.
		live.unexpected = true
	}
	return nil
}

func (live *nftLiveHooks) observeChain(raw json.RawMessage) error {
	var chain nftLiveChain
	err := json.Unmarshal(raw, &chain)
	_, duplicate := live.chains[chain.Name]
	if err != nil || (nftTableID{chain.Family, chain.Table}) != nativeNFTID || chain.Name == "" || duplicate {
		return fmt.Errorf("%w: invalid managed chain", errNFTUnsupportedOutput)
	}
	live.chains[chain.Name] = chain
	return nil
}

func (live *nftLiveHooks) observeRule(raw json.RawMessage) error {
	var rule struct {
		Family, Table, Chain string
		Expr                 []nftExpr
	}
	if err := json.Unmarshal(raw, &rule); err != nil || (nftTableID{rule.Family, rule.Table}) != nativeNFTID || rule.Chain == "" || len(rule.Expr) == 0 {
		return fmt.Errorf("%w: invalid managed rule", errNFTUnsupportedOutput)
	}
	if slices.ContainsFunc(rule.Expr, func(expr nftExpr) bool { return len(expr) != 1 }) {
		return fmt.Errorf("%w: invalid managed rule expression", errNFTUnsupportedOutput)
	}
	live.rules[rule.Chain] = append(live.rules[rule.Chain], rule.Expr)
	return nil
}

// Check cross-object requirements only after the stream has been read.
func (live *nftLiveHooks) validateComplete(found bool) error {
	if !found {
		return fmt.Errorf("%w: missing managed table", errNFTUnsupportedOutput)
	}
	for name := range live.rules {
		if _, ok := live.chains[name]; !ok {
			return fmt.Errorf("%w: rule has no managed chain", errNFTUnsupportedOutput)
		}
	}
	return nil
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
