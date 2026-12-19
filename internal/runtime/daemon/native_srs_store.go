package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/resourceexchange"
	"golang.org/x/sys/unix"
)

var (
	ErrNativeSRSMissing = errors.New("native SRS file is missing or damaged; upload or fetch it again")
	ErrNativeSRSBusy    = errors.New("another native SRS operation is in progress")
)

const nativeSRSStorageLimit = 64 << 20
const nativeSRSStageLifetime = 24 * time.Hour

func validNativeDigest(s string) bool {
	return len(s) == sha256.Size*2 && strings.Trim(s, "0123456789abcdef") == ""
}

// StageNativeSRS validates and durably stages immutable bytes without changing routing.
func (d *Daemon) StageNativeSRS(ctx context.Context, data []byte) (string, error) {
	if !d.nativeSRSWork.TryLock() {
		return "", ErrNativeSRSBusy
	}
	defer d.nativeSRSWork.Unlock()
	return d.stageNativeSRS(ctx, data)
}

func (d *Daemon) stageNativeSRS(ctx context.Context, data []byte) (string, error) {
	count, err := resourceexchange.ValidateNativeSRS(data)
	if err != nil {
		return "", NativeSRSDiagnostic(err.Error())
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	path := model.NativeRuleSetPath(d.nativeSRSDir, digest)
	// Serialize publication and collection with config activation.
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.applyAdmissionLocked(ctx); err != nil {
		return "", err
	}
	if current, err := readNativeSRS(d.nativeSRSDir, digest); err == nil {
		current.Close()
		now := time.Now()
		if err := os.Chtimes(path, now, now); err != nil {
			return "", errors.New("cannot retain staged native SRS file")
		}
		d.rememberNativeSRSRuleCountLocked(digest, count)
		return digest, nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", errors.New("cannot create native SRS storage")
	}
	used, err := d.collectNativeSRSLocked(dir, digest)
	if err != nil {
		return "", errors.New("cannot inspect native SRS storage")
	}
	if int64(len(data))+used > nativeSRSStorageLimit {
		return "", errors.New("native SRS storage limit exceeded")
	}
	if err := putNativeSRS(path, data); err != nil {
		return "", errors.New("cannot store native SRS file")
	}
	d.rememberNativeSRSRuleCountLocked(digest, count)
	return digest, nil
}

// OpenNativeSRS opens an integrity-checked stored file by digest for backup.
func (d *Daemon) OpenNativeSRS(digest string) (*os.File, error) {
	if !validNativeDigest(digest) {
		return nil, ErrNativeSRSMissing
	}
	return readNativeSRS(d.nativeSRSDir, digest)
}

func readNativeSRS(dir, digest string) (*os.File, error) {
	root, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrNativeSRSMissing
	}
	defer unix.Close(root)
	// A validated digest selects a direct child; do not follow a blob symlink.
	fd, err := unix.Openat(root, digest+".srs", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrNativeSRSMissing
	}
	file := os.NewFile(uintptr(fd), "native-srs")
	info, err := file.Stat()
	if err == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= resourceexchange.MaxNativeSRSBytes {
		h := sha256.New()
		if _, err = io.Copy(h, io.LimitReader(file, resourceexchange.MaxNativeSRSBytes+1)); err == nil && hex.EncodeToString(h.Sum(nil)) == digest {
			if _, err := file.Seek(0, io.SeekStart); err == nil {
				return file, nil
			}
		}
	}
	file.Close()
	return nil, ErrNativeSRSMissing
}

func putNativeSRS(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".stage-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if err := errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	root, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(root.Sync(), root.Close())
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
			data, err := io.ReadAll(io.LimitReader(file, resourceexchange.MaxNativeSRSBytes+1))
			if err == nil {
				if count, err := resourceexchange.NativeSRSRuleCount(data); err == nil {
					d.setNativeSRSRuleCountLocked(source.Digest, count)
				}
			}
		}
		file.Close()
	}
	return nil
}

// collectNativeSRSLocked only expires unreferenced staging bytes. Unknown
// storage history disables cleanup rather than risking a rollback asset.
func (d *Daemon) collectNativeSRSLocked(dir, replacing string) (int64, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	keep, canCollect := d.nativeSRSCollectionPolicyLocked()
	cutoff := time.Now().Add(-nativeSRSStageLifetime)
	replacement := replacing + ".srs"
	var used int64
	for _, entry := range entries {
		name := entry.Name()
		if name == replacement {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return 0, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if canCollect && expiredNativeSRSStaging(name, info.ModTime(), cutoff, keep) {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				return 0, err
			}
			continue
		}
		used += info.Size()
	}
	return used, nil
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
	retain(d.unsaved)
	retain(d.rollbackPending)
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

// expiredNativeSRSStaging leaves unknown names alone even when they are old.
func expiredNativeSRSStaging(name string, modified, cutoff time.Time, keep map[string]bool) bool {
	if !modified.Before(cutoff) {
		return false
	}
	digest, blob := strings.CutSuffix(name, ".srs")
	return blob && validNativeDigest(digest) && !keep[digest] || strings.HasPrefix(name, ".stage-")
}
