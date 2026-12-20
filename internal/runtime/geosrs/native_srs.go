package geosrs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/resourceexchange"
	"golang.org/x/sys/unix"
)

const (
	// StorageLimit bounds total bytes kept in the native SRS storage directory.
	StorageLimit = 64 << 20
	// StageLifetime is the retention window before unreferenced staged files expire.
	StageLifetime = 24 * time.Hour
)

var (
	// ErrMissing indicates a native SRS blob is absent, corrupt, or fails integrity checks.
	ErrMissing = errors.New("native SRS file is missing or damaged; upload or fetch it again")
	// ErrStorageLimit indicates staging a new blob would exceed StorageLimit.
	ErrStorageLimit = errors.New("native SRS storage limit exceeded")
)

// ValidDigest reports whether s is a lowercase 64-character SHA-256 hex digest.
func ValidDigest(s string) bool {
	return len(s) == sha256.Size*2 && strings.Trim(s, "0123456789abcdef") == ""
}

// ValidateAndDigest validates raw native SRS bytes and returns their SHA-256
// hex digest and rule count.
func ValidateAndDigest(data []byte) (string, int, error) {
	count, err := resourceexchange.ValidateNativeSRS(data)
	if err != nil {
		return "", 0, err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), count, nil
}

// OpenNativeSRS opens an integrity-checked native SRS file in dir by digest,
// rejecting symlinks, non-regular files, oversized blobs, and hash mismatches.
func OpenNativeSRS(dir, digest string) (*os.File, error) {
	if !ValidDigest(digest) {
		return nil, ErrMissing
	}
	root, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrMissing
	}
	defer unix.Close(root)
	// A validated digest selects a direct child; do not follow a blob symlink.
	fd, err := unix.Openat(root, digest+".srs", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrMissing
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
	return nil, ErrMissing
}

// ReadRuleCount reads a bounded native SRS file and returns its rule node count.
func ReadRuleCount(file *os.File) (int, error) {
	data, err := io.ReadAll(io.LimitReader(file, resourceexchange.MaxNativeSRSBytes+1))
	if err != nil {
		return 0, err
	}
	return resourceexchange.NativeSRSRuleCount(data)
}

// WriteNativeSRS atomically writes data to path via a synced temporary file in
// the same directory and syncs the parent directory after rename.
func WriteNativeSRS(path string, data []byte) error {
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

// StageNativeSRS durably stores or refreshes retention for a validated native
// SRS blob under dir. The optional policy callback supplies retained digests
// and whether expired staging files may be removed, and is only called when a
// new file must be written.
func StageNativeSRS(dir, digest string, data []byte, now time.Time, policy func() (keep map[string]bool, canCollect bool)) error {
	if !ValidDigest(digest) {
		return ErrMissing
	}
	if now.IsZero() {
		now = time.Now()
	}
	path := model.NativeRuleSetPath(dir, digest)
	if current, err := OpenNativeSRS(dir, digest); err == nil {
		current.Close()
		if err := os.Chtimes(path, now, now); err != nil {
			return errors.New("cannot retain staged native SRS file")
		}
		return nil
	}
	storageDir := filepath.Dir(path)
	if err := os.MkdirAll(storageDir, 0o700); err != nil {
		return errors.New("cannot create native SRS storage")
	}
	var keep map[string]bool
	var canCollect bool
	if policy != nil {
		keep, canCollect = policy()
	}
	used, err := CollectNativeSRS(storageDir, digest, now, keep, canCollect)
	if err != nil {
		return errors.New("cannot inspect native SRS storage")
	}
	if int64(len(data))+used > StorageLimit {
		return ErrStorageLimit
	}
	if err := WriteNativeSRS(path, data); err != nil {
		return errors.New("cannot store native SRS file")
	}
	return nil
}

// CollectNativeSRS sums regular file usage in dir, skipping replacing+".srs",
// and deletes expired unreferenced staging blobs when canCollect is true.
func CollectNativeSRS(dir, replacing string, now time.Time, keep map[string]bool, canCollect bool) (int64, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	if now.IsZero() {
		now = time.Now()
	}
	cutoff := now.Add(-StageLifetime)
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
		if canCollect && ExpiredStaging(name, info.ModTime(), cutoff, keep) {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				return 0, err
			}
			continue
		}
		used += info.Size()
	}
	return used, nil
}

// ExpiredStaging reports whether a staging file or unreferenced digest blob is
// older than cutoff. Unknown filenames are left untouched even when old.
func ExpiredStaging(name string, modified, cutoff time.Time, keep map[string]bool) bool {
	if !modified.Before(cutoff) {
		return false
	}
	digest, blob := strings.CutSuffix(name, ".srs")
	return blob && ValidDigest(digest) && !keep[digest] || strings.HasPrefix(name, ".stage-")
}
