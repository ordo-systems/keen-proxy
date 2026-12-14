// Package tools exposes the installers to the managed updater.
package tools

import _ "embed"

// Bootstrap is the same installer used for command-line release transactions.
//
//go:embed bootstrap.sh
var Bootstrap []byte

// PackageInstall performs an explicitly requested package handoff.
//
//go:embed package-install.sh
var PackageInstall []byte
