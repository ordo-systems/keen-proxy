package support

import (
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

// FirewallEvent retains only known firewall metadata for watchdog/firewall entries.
// Historical journal payloads are untrusted, even when they claim to originate from the watchdog.
func FirewallEvent(e journal.Entry) *journal.FirewallEvent {
	if e.Firewall == nil || e.Actor != "watchdog" || e.Target != "firewall" {
		return nil
	}
	outcome := known(e.Firewall.Outcome, "restored", "apply_failed", "verify_failed")
	if outcome == "" {
		return nil
	}
	var insert *journal.FirewallCheck
	if outcome == "apply_failed" {
		insert = firewallCheck(e.Firewall.Insert)
		if insert != nil {
			insert.Error = ""
		}
	}
	return &journal.FirewallEvent{
		Trigger:    known(e.Firewall.Trigger, "netfilter_hook", "fw4_event", "watchdog"),
		DurationMS: firewallDuration(e.Firewall.DurationMS),
		Outcome:    outcome,
		Before:     firewallCheck(e.Firewall.Before),
		After:      firewallCheck(e.Firewall.After),
		ApplyError: FailureClass(e.Firewall.ApplyError),
		Restore:    restoreDiagnostic(e.Firewall.Restore),
		Insert:     insert,
	}
}

// FirewallApply retains sanitized restore diagnostics for failed configuration apply records.
func FirewallApply(e journal.Entry) *journal.FirewallApplyDiagnostic {
	if e.FirewallApply == nil || e.Action != "Configuration apply failed" || e.Target != "config" || e.Result != "error" {
		return nil
	}
	restore := restoreDiagnostic(e.FirewallApply.Restore)
	rollback := restoreDiagnostic(e.FirewallApply.RollbackRestore)
	if restore == nil && rollback == nil {
		return nil
	}
	return &journal.FirewallApplyDiagnostic{Restore: restore, RollbackRestore: rollback}
}

func restoreDiagnostic(f *journal.RestoreDiagnostic) *journal.RestoreDiagnostic {
	if f == nil {
		return nil
	}
	safe := &journal.RestoreDiagnostic{Wait: f.Wait, ExitCode: f.ExitCode}
	if safe.ExitCode < 0 || safe.ExitCode > 255 {
		safe.ExitCode = -1
	}
	if f.Line > 0 {
		safe.Line = f.Line
		safe.Table = known(f.Table, "nat", "mangle", "filter")
		safe.Operation = known(f.Operation, "table", "declare_chain", "append_rule", "commit")
		safe.Chain = known(f.Chain, netfilter.ChainDNS, netfilter.ChainDNSGuard, netfilter.ChainTCP, netfilter.ChainUDP, netfilter.ChainQUIC)
		safe.Target = known(f.Target, "RETURN", "REDIRECT", "TPROXY", "REJECT")
	}
	return safe
}

func firewallDuration(ms *int64) *int64 {
	if ms == nil || *ms < 0 {
		return nil
	}
	return ms
}

func firewallCheck(check *journal.FirewallCheck) *journal.FirewallCheck {
	if check == nil {
		return nil
	}
	// Match a whole owned jump, rather than allowing arbitrary chain names.
	for _, jump := range (netfilter.Plan{Mode: model.InterceptTProxy}).Jumps() {
		if check.Table == jump.Table && check.Chain == jump.From && check.Target == jump.To {
			exitCode := check.ExitCode
			if exitCode < 0 || exitCode > 255 {
				exitCode = -1
			}
			return &journal.FirewallCheck{
				Table: jump.Table, Chain: jump.From, Target: jump.To, ExitCode: exitCode,
				Reason: known(check.Reason, "execution_failed", "command_failed", "check_failed", "timeout", "canceled", netfilter.MissingJumpTarget),
				Error:  FailureClass(check.Error),
			}
		}
	}
	return nil
}
