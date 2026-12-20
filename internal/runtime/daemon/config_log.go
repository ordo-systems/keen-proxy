package daemon

import (
	"context"
	"errors"
	"fmt"
	"syscall"

	"github.com/ordo-systems/keen-proxy/internal/domain/fakeip"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
)

// ErrEngineApply matches failures while sing-box constructs and starts the
// compiled configuration. Their text can quote local files named by raw
// profiles, so callers without the panel token must not see it.
var ErrEngineApply = errors.New("sing-box could not apply the configuration")

// engineApplyStage names the stage in which the engine constructs and starts
// compiled sing-box objects.
const engineApplyStage = "sing-box apply"

// configStageError carries an explicit safe stage or reason alongside the
// original error returned to the caller. Never log the original as a fallback.
type configStageError struct {
	reason string
	cause  error
}

func (e *configStageError) Error() string {
	if e.cause == nil {
		return e.reason
	}
	return e.cause.Error()
}

func (e *configStageError) Unwrap() error { return e.cause }

// Is reports engine-construction failures as ErrEngineApply without changing
// the message shown to callers holding the panel token.
func (e *configStageError) Is(target error) bool {
	return target == ErrEngineApply && e.reason == engineApplyStage
}

func atConfigStage(err error, reason string) error {
	if err == nil {
		return nil
	}
	return &configStageError{reason: reason, cause: err}
}

// savedRecoveryActivationError reports the durable save without disclosing
// raw address-book paths or I/O errors to either the API or audit log.
type savedRecoveryActivationError struct{ cause error }

func (e *savedRecoveryActivationError) Error() string {
	return "saved configuration, but activation failed; interception remains inactive: " + configFailureReason(e.cause)
}

func (e *savedRecoveryActivationError) Unwrap() error { return e.cause }

// configFailureReason gives recovery and known public errors priority over
// stage diagnostics. It never falls back to the original error text.
func configFailureReason(err error) string {
	var savedFailure *savedRecoveryActivationError
	if errors.As(err, &savedFailure) {
		return savedFailure.Error()
	}
	for _, public := range [...]error{
		fakeip.ErrExhausted,
		engine.ErrFakeIPStore,
		compile.ErrIngressRuleBudget,
		compile.ErrOpenWrtScopeTopology,
		compile.ErrSubscriptionProfile,
		geoip.ErrTooManyNetworks,
		geoip.ErrDatabaseTooLarge,
		geoip.ErrInvalidTree,
	} {
		if errors.Is(err, public) {
			return public.Error()
		}
	}
	if compile.RejectedSavedConnection(err) != nil {
		return compile.RejectedSavedConnection(err).Error()
	}
	return configFailureWithDetail(err, configFailureStage(err))
}

// configFailureStage prefers an explicit stage over inferred sentinels, even
// if the sentinel appears first in a joined error.
func configFailureStage(err error) string {
	var staged *configStageError
	if errors.As(err, &staged) {
		return staged.reason
	}
	for _, stage := range [...]error{errProtectionPreflight, errPolicyRouteAcquisition, errInstallInterception} {
		if errors.Is(err, stage) {
			return stage.Error()
		}
	}
	return "apply interception configuration"
}

// configFailureWithDetail reports firewall metadata before generic causes.
func configFailureWithDetail(err error, reason string) string {
	var restore *netfilter.RestoreFailure
	if errors.As(err, &restore) {
		if restore.Line > 0 {
			return fmt.Sprintf("%s: iptables-restore failed at line %d (exit %d)", reason, restore.Line, restore.ExitCode)
		}
		if restore.ExitCode >= 0 {
			return fmt.Sprintf("%s: iptables-restore failed (exit %d)", reason, restore.ExitCode)
		}
		return reason + ": iptables-restore failed"
	}
	var jump *netfilter.JumpInsertFailure
	if errors.As(err, &jump) {
		if jump.ExitCode >= 0 {
			return fmt.Sprintf("%s: could not insert firewall jump (%s, exit %d)", reason, jump.Reason, jump.ExitCode)
		}
		return fmt.Sprintf("%s: could not insert firewall jump (%s)", reason, jump.Reason)
	}
	for _, detail := range [...]struct {
		cause  error
		suffix string
	}{
		{context.DeadlineExceeded, "timed out"},
		{context.Canceled, "canceled"},
		{syscall.EADDRINUSE, "address already in use"},
		{syscall.EADDRNOTAVAIL, "address not available"},
	} {
		if errors.Is(err, detail.cause) {
			return reason + ": " + detail.suffix
		}
	}
	return reason
}
