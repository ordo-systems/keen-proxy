package configstore

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	rulesPrefix     = "rules-"
	snapshotPrefix  = "snapshot-"
	backupPrefix    = "pre-upgrade-"
	previousBackup  = "pre-upgrade-previous-"
	tempPrefix      = "tmp-"
	objectExtension = ".yaml"
)

const (
	writeObject  = "write object"
	syncObject   = "sync object"
	syncObjects  = "sync objects directory"
	stageRoot    = "stage root"
	syncRootFile = "sync staged root"
	prepareRoot  = "sync before replacing root"
	renameRoot   = "replace root"
	syncRoot     = "sync replaced root"
)

// Lock and resolve everything relative to pinned directories. The parent
// directory's inode does not change on commit, and readers never create files.
// Configurations sharing a directory also share its lock, not its object names.
type store struct {
	dir         *os.File
	objects     *os.File
	name        string
	unpublished []string           // immutable objects created by the current write
	fault       func(string) error // transaction boundaries for fault injection
}

func openStore(path string, lock int) (*store, error) {
	dirName, name := filepath.Split(path)
	if name == "" || name == "." || name == ".." {
		return nil, &os.PathError{Op: "open configuration", Path: path, Err: os.ErrInvalid}
	}
	dirName = filepath.Clean(dirName)
	dir, err := openAt(unix.AT_FDCWD, dirName, dirName, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(dir.Fd()), lock)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		dir.Close()
		return nil, &os.PathError{Op: "lock configuration directory", Path: dirName, Err: err}
	}
	return &store{dir: dir, name: name}, nil
}

func (s *store) close() {
	if s.objects != nil {
		s.objects.Close()
	}
	s.dir.Close()
}

func openAt(dir int, name, path string, flags int) (*os.File, error) {
	fd, err := unix.Openat(dir, name, flags|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

func openChild(dir *os.File, name string, flags int) (*os.File, error) {
	return openAt(int(dir.Fd()), name, filepath.Join(dir.Name(), name), flags)
}

func readFile(dir *os.File, name string) ([]byte, error) {
	f, err := openRegular(dir, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

func openRegular(dir *os.File, name string) (*os.File, error) {
	// Do not block on a FIFO in the location of an expected regular file.
	f, err := openChild(dir, name, unix.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, &os.PathError{Op: "read", Path: f.Name(), Err: errors.New("not a regular file")}
	}
	return f, nil
}

func (s *store) openObjects(create bool) error {
	if s.objects != nil {
		return nil
	}
	name := s.name + ".store"
	if create {
		if err := unix.Mkdirat(int(s.dir.Fd()), name, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return &os.PathError{Op: "mkdir", Path: filepath.Join(s.dir.Name(), name), Err: err}
		}
	}
	objects, err := openChild(s.dir, name, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	st, err := objects.Stat()
	if err != nil {
		objects.Close()
		return err
	}
	if st.Mode().Perm()&0o077 != 0 {
		objects.Close()
		return fmt.Errorf("%s: storage directory must be private", objects.Name())
	}
	s.objects = objects
	return nil
}

func objectName(prefix, ref string) string { return prefix + ref + objectExtension }

func (s *store) openObject(name string) (*os.File, error) {
	if err := s.openObjects(false); err != nil {
		return nil, objectReadError(name, err)
	}
	f, err := openRegular(s.objects, name)
	if err != nil {
		return nil, objectReadError(name, err)
	}
	return f, nil
}

func (s *store) readObject(prefix, ref string) ([]byte, error) {
	name := objectName(prefix, ref)
	f, err := s.openObject(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, objectReadError(name, err)
	}
	if digest(raw) != ref {
		return nil, fmt.Errorf("%s: content digest mismatch", name)
	}
	return raw, nil
}

// verifyRules checks a trusted immutable revision when its logical groups are
// already available or not needed. It never allocates a copy of the object.
func (s *store) verifyRules(ref string) error {
	name := objectName(rulesPrefix, ref)
	f, err := s.openObject(name)
	if err != nil {
		return err
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return objectReadError(name, err)
	}
	var sum [sha256.Size]byte
	var encoded [2 * sha256.Size]byte
	hex.Encode(encoded[:], hash.Sum(sum[:0]))
	if string(encoded[:]) != ref {
		return fmt.Errorf("%s: content digest mismatch", name)
	}
	return nil
}

func objectReadError(name string, err error) error {
	if errors.Is(err, os.ErrNotExist) {
		// An absent dependency is corruption, not an absent optional snapshot.
		// Keep os.ErrNotExist out of the chain so callers do not mistake
		// corruption for an absent optional snapshot.
		return fmt.Errorf("managed object %s is missing: %s", name, err.Error())
	}
	return fmt.Errorf("read managed object %s: %w", name, err)
}

func (s *store) before(step string) error {
	if s.fault != nil {
		return s.fault(step)
	}
	return nil
}

func (s *store) sync(dir *os.File, step string) error {
	if err := s.before(step); err != nil {
		return err
	}
	return dir.Sync()
}

func (s *store) stage(raw []byte, writeStep, syncStep string) (string, error) {
	var entropy [16]byte
	rand.Read(entropy[:])
	var encoded [len(tempPrefix) + 2*len(entropy)]byte
	copy(encoded[:], tempPrefix)
	hex.Encode(encoded[len(tempPrefix):], entropy[:])
	name := string(encoded[:])
	f, err := openChild(s.objects, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL)
	if err != nil {
		return "", err
	}
	err = s.before(writeStep)
	if err == nil {
		_, err = f.Write(raw)
	}
	if err == nil {
		err = s.sync(f, syncStep)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		s.unlinkObject(name)
		return "", err
	}
	return name, nil
}

func (s *store) putObject(name string, raw []byte) error {
	old, err := readFile(s.objects, name)
	if err == nil {
		if !bytes.Equal(old, raw) {
			return fmt.Errorf("%s: existing immutable object has different content", name)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp, err := s.stage(raw, writeObject, syncObject)
	if err != nil {
		return err
	}
	defer s.unlinkObject(tmp)
	// Unlike rename, link can publish a staged regular file without replacing
	// an existing immutable object, even if a non-cooperating process raced.
	fd := int(s.objects.Fd())
	if err := unix.Linkat(fd, tmp, fd, name, 0); err != nil {
		return &os.PathError{Op: "publish managed object", Path: filepath.Join(s.objects.Name(), name), Err: err}
	}
	s.unpublished = append(s.unpublished, name)
	return nil
}

// A failed write can supply a missing dependency of the unchanged root.
// Retain such objects even when this attempt first published them.
func (s *store) discardUnpublished(old *manifest) {
	if len(s.unpublished) == 0 {
		return
	}
	var previousRules string
	knownRules := true
	if old.Previous != "" {
		prev, err := s.readSnapshot(old.Previous)
		previousRules, knownRules = prev.Rules, err == nil
	}
	for _, name := range s.unpublished {
		if old.Rules != "" && (!unreachable(name, old, previousRules) ||
			!knownRules && strings.HasPrefix(name, rulesPrefix)) {
			continue
		}
		s.unlinkObject(name)
	}
	s.unpublished = nil
}

func (s *store) unlinkObject(name string) {
	_ = unix.Unlinkat(int(s.objects.Fd()), name, 0)
}

// Cleanup cannot invalidate a durable commit. Only recognizable, unreferenced
// objects in this private directory are candidates, never pre-upgrade backups.
func (s *store) cleanup(m *manifest, previousRules string) {
	names, err := s.objects.Readdirnames(-1)
	if err != nil {
		return
	}
	for _, name := range names {
		if !unreachable(name, m, previousRules) {
			continue
		}
		var st unix.Stat_t
		if unix.Fstatat(int(s.objects.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG {
			s.unlinkObject(name)
		}
	}
}

func unreachable(name string, m *manifest, previousRules string) bool {
	if ref, ok := strings.CutPrefix(name, tempPrefix); ok {
		return len(ref) == 32 && lowerHex(ref)
	}
	if m == nil {
		return false // No verified history: collect only abandoned staging files.
	}
	name, ok := strings.CutSuffix(name, objectExtension)
	if !ok {
		return false
	}
	if ref, ok := strings.CutPrefix(name, rulesPrefix); ok {
		return validDigest(ref) && ref != m.Rules && ref != previousRules
	}
	if ref, ok := strings.CutPrefix(name, snapshotPrefix); ok {
		return validDigest(ref) && ref != m.Previous
	}
	return false
}
