package kmods

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"
)

// TProxyReadiness reports preliminary IPv4 TPROXY readiness, not traffic health.
type TProxyReadiness struct {
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

const (
	TProxyReady       = "ready"
	TProxyUnavailable = "unavailable"
	TProxyUnknown     = "unknown"
	TProxyProbeFailed = "probe_failed"
)

const (
	kernelRelease = "/proc/sys/kernel/osrelease"
	ipv4Targets   = "/proc/net/ip_tables_targets"
	ipv4Tables    = "/proc/net/ip_tables_names"
	kernelModules = "/proc/modules"
)

var (
	keeneticRelease = regexp.MustCompile(`^[0-9]+\.[0-9]+(\.[0-9]+)?-ndm(-[0-9]+)?$`)
	legacyVersion   = regexp.MustCompile(`^iptables v(1\.[0-9]+\.[0-9]+ \(legacy\)|1\.[0-6]\.[0-9]+)$`)
)

// ProbeTProxyReadiness checks the configured firewall tools without installing rules.
// A legacy kernel inventory does not describe the nftables backend.
func ProbeTProxyReadiness(ctx context.Context, iptables string) TProxyReadiness {
	return probeTProxy(ctx, iptables, os.ReadFile, os.Stat, iptablesVersion)
}

func iptablesVersion(ctx context.Context, name string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, "--version")
	cmd.Env = append(cmd.Environ(), "LC_ALL=C")
	cmd.WaitDelay = 100 * time.Millisecond
	return cmd.Output()
}

func probeTProxy(ctx context.Context, iptables string, readFile func(string) ([]byte, error), stat func(string) (os.FileInfo, error), version func(context.Context, string) ([]byte, error)) TProxyReadiness {
	unknown := TProxyReadiness{State: TProxyUnknown, Reason: TProxyProbeFailed}
	if iptables == "" {
		return unknown
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	release, err := legacyKeenetic(ctx, iptables, readFile, version)
	if err != nil || ctx.Err() != nil {
		return unknown
	}
	if release == "" {
		return TProxyReadiness{State: TProxyUnknown}
	}
	return probeTProxyInventory(ctx, release, readFile, stat)
}

func probeTProxyInventory(ctx context.Context, release string, readFile func(string) ([]byte, error), stat func(string) (os.FileInfo, error)) TProxyReadiness {
	unknown := TProxyReadiness{State: TProxyUnknown, Reason: TProxyProbeFailed}
	// Empty and unreadable inventories are not evidence that a target is absent.
	targets, err := readFile(ipv4Targets)
	if err != nil || len(bytes.TrimSpace(targets)) == 0 || ctx.Err() != nil {
		return unknown
	}
	if !inventoryContains(targets, "TPROXY") {
		reason := missingTProxyTargetReason(release, readFile, stat)
		if ctx.Err() != nil {
			return unknown
		}
		return TProxyReadiness{State: TProxyUnavailable, Reason: reason}
	}
	// Looking up a missing legacy table can autoload its kernel module even
	// with the iptables userspace loader disabled. Read only the inventory:
	// an unregistered table might simply not be loaded yet.
	tables, err := readFile(ipv4Tables)
	if err != nil || ctx.Err() != nil {
		return unknown
	}
	if inventoryContains(tables, "mangle") {
		return TProxyReadiness{State: TProxyReady}
	}
	return TProxyReadiness{State: TProxyUnknown}
}

// missingTProxyTargetReason attributes an absent target to an unloaded module only with positive inventory evidence.
func missingTProxyTargetReason(release string, readFile func(string) ([]byte, error), stat func(string) (os.FileInfo, error)) string {
	if info, err := stat(filepath.Join("/lib/modules", release, "xt_TPROXY.ko")); err == nil && info.Mode().IsRegular() {
		if modules, err := readFile(kernelModules); err == nil && !moduleListed(modules, "xt_TPROXY") {
			return "module_not_loaded"
		}
	}
	return "target_not_registered"
}

func inventoryContains(inventory []byte, name string) bool {
	for line := range bytes.SplitSeq(inventory, []byte("\n")) {
		if bytes.Equal(bytes.TrimSpace(line), []byte(name)) {
			return true
		}
	}
	return false
}

func moduleListed(modules []byte, name string) bool {
	for line := range bytes.SplitSeq(modules, []byte("\n")) {
		// /proc/modules starts each line with the module name followed by a space.
		module, _, ok := bytes.Cut(line, []byte(" "))
		if ok && bytes.Equal(module, []byte(name)) {
			return true
		}
	}
	return false
}
