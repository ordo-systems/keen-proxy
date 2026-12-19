//go:build !linux

package update

import "context"

// EntwarePrereqs reports non-applicable outside Linux.
func (m *Manager) EntwarePrereqs(context.Context) EntwarePrereqs {
	return nonApplicableEntwarePrereqs()
}

// InstallEntwarePrereqs is unavailable outside Linux.
func (m *Manager) InstallEntwarePrereqs(context.Context) (EntwarePrereqs, error) {
	return nonApplicableEntwarePrereqs(), ErrEntwarePrereqsUnavailable
}
