package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/geosrs"
)

var (
	ErrNativeSRSMissing = geosrs.ErrMissing
	ErrNativeSRSBusy    = errors.New("another native SRS operation is in progress")
)

const nativeSRSStageLifetime = geosrs.StageLifetime

// StageNativeSRS validates and durably stages immutable bytes without changing routing.
func (d *Daemon) StageNativeSRS(ctx context.Context, data []byte) (string, error) {
	if !d.nativeSRSWork.TryLock() {
		return "", ErrNativeSRSBusy
	}
	defer d.nativeSRSWork.Unlock()
	return d.stageNativeSRS(ctx, data)
}

func (d *Daemon) stageNativeSRS(ctx context.Context, data []byte) (string, error) {
	digest, count, err := geosrs.ValidateAndDigest(data)
	if err != nil {
		return "", NativeSRSDiagnostic(err.Error())
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// Serialize publication and collection with config activation.
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.applyAdmissionLocked(ctx); err != nil {
		return "", err
	}
	if err := geosrs.StageNativeSRS(d.nativeSRSDir, digest, data, time.Now(), d.nativeSRSCollectionPolicyLocked); err != nil {
		return "", err
	}
	d.rememberNativeSRSRuleCountLocked(digest, count)
	return digest, nil
}

// OpenNativeSRS opens an integrity-checked stored file by digest for backup.
func (d *Daemon) OpenNativeSRS(digest string) (*os.File, error) {
	return geosrs.OpenNativeSRS(d.nativeSRSDir, digest)
}

func (d *Daemon) rememberNativeSRSRuleCountLocked(digest string, count int) {
	d.setNativeSRSRuleCountLocked(digest, count)
	d.pruneNativeSRSRuleCountsLocked(nil, digest)
}

func (d *Daemon) setNativeSRSRuleCountLocked(digest string, count int) {
	if d.nativeSRSRuleCounts == nil {
		d.nativeSRSRuleCounts = make(map[string]int)
	}
	d.nativeSRSRuleCounts[digest] = count
}

// Bound metadata for uploads never applied; preserve the current and candidate
// snapshots so a failed Apply cannot make an active count disappear.
func (d *Daemon) pruneNativeSRSRuleCountsLocked(candidate *model.Config, staged string) {
	if len(d.nativeSRSRuleCounts) <= 2*model.MaxNativeRuleSets {
		return
	}
	keep := make(map[string]int)
	for _, cfg := range [2]*model.Config{d.cfg, candidate} {
		if cfg != nil {
			for _, source := range cfg.NativeRuleSets {
				if count := d.nativeSRSRuleCounts[source.Digest]; count != 0 {
					keep[source.Digest] = count
				}
			}
		}
	}
	if count := d.nativeSRSRuleCounts[staged]; count != 0 {
		keep[staged] = count
	}
	d.nativeSRSRuleCounts = keep
}

func (d *Daemon) checkNativeSRS(cfg *model.Config) error {
	if len(cfg.NativeRuleSets) == 0 {
		return nil
	}
	defer d.pruneNativeSRSRuleCountsLocked(cfg, "")
	for _, source := range cfg.NativeRuleSets {
		file, err := d.OpenNativeSRS(source.Digest)
		if err != nil {
			return fmt.Errorf("native SRS %q: %w", source.ID, err)
		}
		if d.nativeSRSRuleCounts[source.Digest] == 0 {
			// Applied blobs can predate this process or have been evicted while
			// staged. Count once after integrity checking, not on status polls.
			if count, err := geosrs.ReadRuleCount(file); err == nil {
				d.setNativeSRSRuleCountLocked(source.Digest, count)
			}
		}
		file.Close()
	}
	return nil
}

// collectNativeSRSLocked only expires unreferenced staging bytes. Unknown
// storage history disables cleanup rather than risking a rollback asset.
func (d *Daemon) collectNativeSRSLocked(dir, replacing string) (int64, error) {
	keep, canCollect := d.nativeSRSCollectionPolicyLocked()
	return geosrs.CollectNativeSRS(dir, replacing, time.Now(), keep, canCollect)
}

// nativeSRSCollectionPolicyLocked protects live and recoverable revisions and
// allows expiry only when the saved history is readable or absent.
func (d *Daemon) nativeSRSCollectionPolicyLocked() (map[string]bool, bool) {
	keep := map[string]bool{}
	retain := func(cfg *model.Config) {
		if cfg != nil {
			for _, source := range cfg.NativeRuleSets {
				keep[source.Digest] = true
			}
		}
	}
	retain(d.cfg)
	retain(d.apply.unsavedLocked())
	retain(d.apply.rollbackPendingLocked())
	for _, state := range d.nativeSRSState {
		keep[state.PendingDigest] = true
	}
	if d.opt.ConfigPath == "" {
		return keep, true
	}
	current, currentErr := configstore.Load(d.opt.ConfigPath)
	previous, previousErr := configstore.Previous(d.opt.ConfigPath)
	retain(current)
	retain(previous)
	return keep, (currentErr == nil || errors.Is(currentErr, os.ErrNotExist)) &&
		(previousErr == nil || errors.Is(previousErr, os.ErrNotExist) || errors.Is(previousErr, configstore.ErrNoPrevious))
}
