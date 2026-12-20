package daemon

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/fakeip"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
)

func TestConfigFailureReasonRegression(t *testing.T) {
	const private = "fixture-private-detail"
	raw := errors.New(private)
	link := &compile.LinkQueryError{Connection: "fixture-link"}
	wireGuard := &compile.WireGuardError{Connection: "fixture-peer", Problems: []string{"peer endpoint is required"}}
	stage := atConfigStage(raw, "fixture stage")
	restore := &netfilter.RestoreFailure{
		Err: raw, Line: 1, ExitCode: 2, Table: private, Operation: private, Chain: private, Target: private,
	}
	jump := &netfilter.JumpInsertFailure{
		Jump:     netfilter.Jump{Table: private, From: private, To: private},
		ExitCode: 0, Reason: netfilter.MissingJumpTarget, Err: raw,
	}

	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		// Put the losing error first to distinguish classifier priority from
		// error-tree order. Known public errors replace the stage and suffix.
		{"saved activation over capacity", errors.Join(fakeip.ErrExhausted, &savedRecoveryActivationError{
			cause: fmt.Errorf("%s: %w", private, atConfigStage(context.Canceled, "retry fixture")),
		}), "saved configuration, but activation failed; interception remains inactive: retry fixture: canceled"},
		{"capacity over unavailable", errors.Join(engine.ErrFakeIPStore, fakeip.ErrExhausted),
			"FakeIP address book capacity exceeded (4096 lifetime names); remove unassigned names from FakeIP groups or turn off FakeIP for those groups, then reapply"},
		{"unavailable over budget", errors.Join(compile.ErrIngressRuleBudget, engine.ErrFakeIPStore),
			"FakeIP address book unavailable"},
		{"budget over unsafe topology", errors.Join(compile.ErrOpenWrtScopeTopology, compile.ErrIngressRuleBudget),
			"exceeds the multi-interface firewall rule budget"},
		{"unsafe topology over subscription", errors.Join(compile.ErrSubscriptionProfile, compile.ErrOpenWrtScopeTopology),
			"unsafe openwrt_scope topology"},
		{"subscription over network limit", errors.Join(geoip.ErrTooManyNetworks, compile.ErrSubscriptionProfile),
			"unsupported or unsafe subscription proxy profile"},
		{"network limit over database size", errors.Join(geoip.ErrDatabaseTooLarge, geoip.ErrTooManyNetworks),
			"IP database search tree holds more networks than its node count allows"},
		{"database size over invalid tree", errors.Join(geoip.ErrInvalidTree, geoip.ErrDatabaseTooLarge),
			"IP database exceeds the supported network or prefix count"},
		{"invalid tree over saved connection", errors.Join(link, geoip.ErrInvalidTree), "IP database search tree is invalid"},
		{"saved link over stage and suffix", errors.Join(stage, restore, wireGuard, link),
			`connection "fixture-link": link has a malformed query; correct the link and apply`},
		{"saved WireGuard", wireGuard, `connection "fixture-peer": wireguard peer endpoint is required; correct the connection and apply`},

		{"explicit stage over topology", errors.Join(errProtectionPreflight, stage), "fixture stage"},
		{"first explicit stage", errors.Join(stage, atConfigStage(raw, "later fixture stage")), "fixture stage"},
		{"topology over policy route", errors.Join(errPolicyRouteAcquisition, errProtectionPreflight), "prepare runtime topology snapshot"},
		{"policy route over interception", errors.Join(errInstallInterception, errPolicyRouteAcquisition), "acquire TPROXY policy route"},
		{"interception with timed out suffix", errors.Join(context.DeadlineExceeded, errInstallInterception), "interception rules: timed out"},

		{"restore over jump", errors.Join(stage, jump, restore), "fixture stage: iptables-restore failed at line 1 (exit 2)"},
		{"restore line without exit", &netfilter.RestoreFailure{Err: raw, Line: 7, ExitCode: -1},
			"apply interception configuration: iptables-restore failed at line 7 (exit -1)"},
		{"restore exit without line", &netfilter.RestoreFailure{Err: raw, ExitCode: 0},
			"apply interception configuration: iptables-restore failed (exit 0)"},
		{"restore without exit or line", &netfilter.RestoreFailure{Err: context.DeadlineExceeded, ExitCode: -1},
			"apply interception configuration: iptables-restore failed"},
		{"jump over generic suffix", errors.Join(context.DeadlineExceeded, jump),
			"apply interception configuration: could not insert firewall jump (missing_target, exit 0)"},
		{"jump without exit", &netfilter.JumpInsertFailure{Err: raw, ExitCode: -1, Reason: "command_failed"},
			"apply interception configuration: could not insert firewall jump (command_failed)"},

		{"deadline over cancellation", errors.Join(context.Canceled, context.DeadlineExceeded), "apply interception configuration: timed out"},
		{"cancellation over busy address", errors.Join(syscall.EADDRINUSE, context.Canceled), "apply interception configuration: canceled"},
		{"busy over unavailable address", fmt.Errorf("%w and %w", syscall.EADDRNOTAVAIL, syscall.EADDRINUSE),
			"apply interception configuration: address already in use"},
		{"unavailable address", syscall.EADDRNOTAVAIL, "apply interception configuration: address not available"},
		{"unknown lookalike", errors.New("context deadline exceeded: " + private), "apply interception configuration"},
		{"nil", nil, "apply interception configuration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.err
			if err != nil {
				err = fmt.Errorf("%s: %w", private, err)
			}
			if got := configFailureReason(err); got != tc.want {
				t.Errorf("safe failure reason = %q, want %q", got, tc.want)
			}
		})
	}
}
