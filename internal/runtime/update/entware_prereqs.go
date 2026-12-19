package update

import "errors"

// ErrEntwarePrereqsUnavailable reports that Entware prerequisite management
// cannot run on this installation or with the current opkg configuration.
var ErrEntwarePrereqsUnavailable = errors.New("Entware package prerequisites cannot be managed on this installation")

// entwarePrereqPackages is the fixed allowlist of Entware packages checked and
// installed for package-based updates.
var entwarePrereqPackages = [...]string{"openssl-util", "wget-ssl", "ca-bundle", "curl"}

// EntwarePackageStatus reports whether one required Entware package is available.
type EntwarePackageStatus struct {
	Name      string `json:"name"`
	Installed bool   `json:"installed"`
}

// EntwarePrereqs reports the Entware prerequisites required for package-based updates.
type EntwarePrereqs struct {
	Applicable       bool                   `json:"applicable"`
	Ready            bool                   `json:"ready"`
	CanInstall       bool                   `json:"can_install"`
	OpkgAvailable    bool                   `json:"opkg_available"`
	ConfigUnreadable bool                   `json:"config_unreadable,omitempty"`
	Packages         []EntwarePackageStatus `json:"packages"`
	ConfigIssues     []string               `json:"config_issues"`
}

func nonApplicableEntwarePrereqs() EntwarePrereqs {
	return EntwarePrereqs{
		Packages:     []EntwarePackageStatus{},
		ConfigIssues: []string{},
	}
}
