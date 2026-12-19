package netfilter

import (
	"context"
	"errors"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// CheckFailure identifies the first required firewall check that failed.
// ExitCode is -1 when the command did not exit normally. Exit code 1 alone
// does not prove that a rule was removed; Error retains the command's evidence.
type CheckFailure struct {
	Table    string `json:"table"`
	Chain    string `json:"chain"`
	Target   string `json:"target"`
	ExitCode int    `json:"exit_code"`
	Reason   string `json:"reason"`
	Error    string `json:"error,omitempty"`
}

// Check inspects the backend's required hooks and fences and retains the first failure.
func (f *Firewall) Check(ctx context.Context, p Plan) *CheckFailure {
	if p.Backend == model.FirewallBackendNFTables {
		return f.checkNFT(ctx, p)
	}
	for _, j := range p.Jumps() {
		if err := f.Run.Run(ctx, "", f.IPTables, "-w", "-t", j.Table, "-C", j.From, "-j", j.To); err != nil {
			exitCode, reason := jumpCommandStatus(ctx, err)
			if reason == "command_failed" && exitCode == 1 {
				reason = "check_failed"
			}
			return &CheckFailure{Table: j.Table, Chain: j.From, Target: j.To, ExitCode: exitCode, Reason: reason, Error: err.Error()}
		}
	}
	if p.FakeIP {
		if err := f.checkFakeIPPoolReject(ctx); err != nil {
			code, reason := jumpCommandStatus(ctx, err)
			if reason == "command_failed" && code == 1 {
				reason = "check_failed"
			}
			return &CheckFailure{Table: "filter", Chain: ChainQUIC, Target: "REJECT", ExitCode: code, Reason: reason, Error: err.Error()}
		}
	}
	if err := f.VerifyOpenWrtScope(ctx, p); err != nil {
		exitCode, reason := jumpCommandStatus(ctx, err)
		return &CheckFailure{Table: "ip " + scopeTable, Chain: "scope hooks", ExitCode: exitCode, Reason: reason, Error: err.Error()}
	}
	return nil
}

func jumpCommandStatus(ctx context.Context, err error) (exitCode int, reason string) {
	exitCode, reason = -1, "execution_failed"
	var exit interface{ ExitCode() int }
	if errors.As(err, &exit) && exit.ExitCode() >= 0 {
		exitCode, reason = exit.ExitCode(), "command_failed"
	}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		reason = "timeout"
	case errors.Is(ctx.Err(), context.Canceled), errors.Is(err, context.Canceled):
		reason = "canceled"
	}
	return exitCode, reason
}
