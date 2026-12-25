//go:build !linux

package netfilter

import "errors"

// Policy routing is unsupported outside Linux; non-Linux builds support local
// development and tests rather than router operation.
var errNotLinux = errors.New("ip rule/route are only available on Linux")

// Apply rejects policy-route installation outside Linux.
func (TProxyRoute) Apply() error { return errNotLinux }

// Ready cannot inspect Linux policy routing on other platforms.
func (TProxyRoute) Ready() (bool, error) { return false, errNotLinux }

// Acquire rejects policy-route acquisition outside Linux.
func (TProxyRoute) Acquire() (func() error, error) { return nil, errNotLinux }

// TProxyRouteLease is unavailable outside Linux.
type TProxyRouteLease struct{}

// Release reports that policy-route cleanup is unavailable outside Linux.
func (*TProxyRouteLease) Release() error { return errNotLinux }

// Reconcile rejects policy-route changes outside Linux.
func (*TProxyRouteLease) Reconcile(TProxyRoute) error { return errNotLinux }

// AcquireLease rejects policy-route acquisition outside Linux.
func (TProxyRoute) AcquireLease() (*TProxyRouteLease, error) { return nil, errNotLinux }

// Preflight cannot inspect Linux policy routing on other platforms.
func (TProxyRoute) Preflight(*TProxyRouteLease) error { return errNotLinux }

// PreflightLegacyRetirement cannot inspect Linux policy rules on other platforms.
func (TProxyRoute) PreflightLegacyRetirement(*TProxyRouteLease) error { return errNotLinux }

// RetireLegacyUnscoped reports that policy-rule cleanup is unavailable outside Linux.
func (TProxyRoute) RetireLegacyUnscoped() error { return errNotLinux }

// Remove reports that Linux policy-route cleanup is unavailable on this platform.
func (TProxyRoute) Remove() error { return errNotLinux }
