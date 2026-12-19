package netfilter

import (
	"context"
	"fmt"

	"github.com/ordo-systems/keen-proxy/internal/domain/fakeip"
)

var forwardToQUIC = Jump{"filter", "FORWARD", ChainQUIC}

func fakeIPPoolReject() []string {
	return []string{"-d", fakeip.Prefix.String(), "-j", "REJECT"}
}

func (f *Firewall) fakeIPFilter(ctx context.Context, args ...string) error {
	return f.Run.Run(ctx, "", f.IPTables, append([]string{"-w", "-t", "filter"}, args...)...)
}

func (f *Firewall) checkFakeIPPoolReject(ctx context.Context) error {
	return f.fakeIPFilter(ctx, append([]string{"-C", ChainQUIC}, fakeIPPoolReject()...)...)
}

// EnsureFakeIPPoolGuard repairs only the existing FORWARD pool fence while
// DNS cannot be admitted. Never flush the owned chain or restore other tables.
func (f *Firewall) EnsureFakeIPPoolGuard(ctx context.Context) error {
	err := f.checkFakeIPPoolReject(ctx)
	if err == nil {
		return f.ensureFakeIPPoolJump(ctx, false)
	}
	if !jumpAbsent(err, forwardToQUIC) {
		return fmt.Errorf("check FakeIP pool rejection: %w", err)
	}
	if err := f.fakeIPFilter(ctx, "-S", ChainQUIC); err != nil {
		if !jumpAbsent(err, forwardToQUIC) {
			return fmt.Errorf("check FakeIP filter chain: %w", err)
		}
		if err := f.fakeIPFilter(ctx, "-N", ChainQUIC); err != nil {
			return fmt.Errorf("create FakeIP filter chain: %w", err)
		}
	}
	if err := f.fakeIPFilter(ctx, append([]string{"-I", ChainQUIC, "1"}, fakeIPPoolReject()...)...); err != nil {
		return fmt.Errorf("insert FakeIP pool rejection: %w", err)
	}
	return f.ensureFakeIPPoolJump(ctx, true)
}

// ensureFakeIPPoolJump connects the rejection rule to FORWARD and verifies
// both pieces after any repair, including one made by the caller.
func (f *Firewall) ensureFakeIPPoolJump(ctx context.Context, verify bool) error {
	checkJump := func() error { return f.fakeIPFilter(ctx, "-C", "FORWARD", "-j", ChainQUIC) }
	if err := checkJump(); err != nil {
		if !jumpAbsent(err, forwardToQUIC) {
			return fmt.Errorf("check FakeIP FORWARD jump: %w", err)
		}
		if err := f.fakeIPFilter(ctx, "-I", "FORWARD", "1", "-j", ChainQUIC); err != nil {
			return describeJumpInsertFailure(ctx, forwardToQUIC, err)
		}
		verify = true
	}
	if !verify {
		return nil
	}
	if err := f.checkFakeIPPoolReject(ctx); err != nil {
		return fmt.Errorf("verify FakeIP pool rejection: %w", err)
	}
	if err := checkJump(); err != nil {
		return fmt.Errorf("verify FakeIP FORWARD jump: %w", err)
	}
	return nil
}
