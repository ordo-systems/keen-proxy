//go:build !linux

package netfilter

import "errors"

// TProxyRoute is unsupported outside Linux; non-Linux builds support local
// development and tests rather than router operation.
type TProxyRoute struct {
	Mark  uint32
	Table int
}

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

// AcquireLease rejects policy-route acquisition outside Linux.
func (TProxyRoute) AcquireLease() (*TProxyRouteLease, error) { return nil, errNotLinux }

// Preflight cannot inspect Linux policy routing on other platforms.
func (TProxyRoute) Preflight(*TProxyRouteLease) error { return errNotLinux }

// Remove reports that Linux policy-route cleanup is unavailable on this platform.
func (TProxyRoute) Remove() error { return errNotLinux }
