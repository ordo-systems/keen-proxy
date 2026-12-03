// Package configstore persists assembled configurations independently of the
// model, JSON API and portable backup formats.
package configstore

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"
)

// ErrDurabilityUncertain means the new root is visible but its directory sync
// failed. Retrying Save with the same configuration does not rotate history.
var ErrDurabilityUncertain = errors.New("configuration durability is uncertain")

// ErrNoPrevious means the current root has no saved predecessor.
var ErrNoPrevious = errors.New("no previous configuration")

// Load reads a legacy or managed configuration without migrating or repairing it.
func Load(path string) (*model.Config, error) {
	s, err := openStore(path, unix.LOCK_SH)
	if err != nil {
		return nil, err
	}
	defer s.close()
	m, legacy, err := s.readRoot()
	if err != nil {
		return nil, err
	}
	if legacy != nil {
		cfg, err := parseLegacy(legacy)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		return cfg, nil
	}
	return s.load(&m)
}

// Previous returns the saved snapshot, or ErrNoPrevious if none is recorded.
// Errors reading the root or any referenced objects indicate broken storage.
func Previous(path string) (*model.Config, error) {
	s, err := openStore(path, unix.LOCK_SH)
	if err != nil {
		return nil, err
	}
	defer s.close()
	m, legacy, err := s.readRoot()
	if err != nil {
		return nil, err
	}
	if legacy != nil {
		raw, err := readFile(s.dir, s.name+".previous")
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoPrevious
		}
		if err != nil {
			return nil, err
		}
		cfg, err := decodeLegacySnapshot(raw)
		if err != nil {
			return nil, fmt.Errorf("parse previous configuration: %w", err)
		}
		return cfg, nil
	}
	if m.Previous == "" {
		return nil, ErrNoPrevious
	}
	return s.loadSnapshot(m.Previous)
}

// Legacy checks the root format, treating a missing root as not yet managed.
func Legacy(path string) (bool, error) {
	s, err := openStore(path, unix.LOCK_SH)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	defer s.close()
	_, legacy, err := s.readRoot()
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	return legacy != nil, err
}

// ConfirmManaged synchronizes a visible managed root under the store's writer
// lock without replacing it or rotating history. Legacy roots are left alone.
func ConfirmManaged(path string) (bool, error) {
	s, err := openStore(path, unix.LOCK_EX)
	if err != nil {
		return false, err
	}
	defer s.close()
	return s.confirmManaged()
}

func (s *store) confirmManaged() (bool, error) {
	m, _, err := s.readRoot()
	if err != nil || m.Rules == "" {
		return false, err
	}
	if err := s.verifyRules(m.Rules); err != nil {
		return true, err
	}
	return true, s.confirm()
}

// Save commits a defaulted configuration and retains the prior distinct
// saved revision.
// A first write over a legacy root also archives the exact old YAML bytes.
// Callers must hold the installer barrier when converting a legacy root.
func Save(path string, cfg *model.Config) error {
	if cfg == nil {
		return errors.New("no configuration to save")
	}
	return update(path, cfg)
}

// Migrate converts a legacy configuration without changing its current and
// previous logical revisions. A managed root is validated and synchronized
// without replacing or rotating its saved snapshot.
// The caller must hold the installer barrier.
func Migrate(path string) error { return update(path, nil) }

func update(path string, cfg *model.Config) error {
	s, err := openStore(path, unix.LOCK_EX)
	if err != nil {
		return err
	}
	defer s.close()
	return s.save(cfg)
}

func (s *store) readRoot() (manifest, []byte, error) {
	raw, err := readFile(s.dir, s.name)
	if err != nil {
		return manifest{}, nil, err
	}
	m, err := decodeRoot(raw)
	if err != nil {
		return manifest{}, nil, fmt.Errorf("parse %s: %w", s.name, err)
	}
	if m.Rules != "" {
		return m, nil, nil
	}
	return manifest{}, raw, nil
}

func parseLegacy(raw []byte) (*model.Config, error) {
	cfg, err := model.Parse(raw)
	if err != nil {
		return nil, err
	}
	if cfg.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported legacy schema_version %d", cfg.SchemaVersion)
	}
	return cfg, nil
}

func decodeLegacySnapshot(raw []byte) (*model.Config, error) {
	m, err := decodeRoot(raw)
	if err != nil {
		return nil, err
	}
	if m.Rules != "" {
		return nil, errors.New("expected a self-contained legacy snapshot")
	}
	return parseLegacy(raw)
}

func (s *store) load(m *manifest) (*model.Config, error) {
	raw, err := s.readObject(rulesPrefix, m.Rules)
	if err != nil {
		return nil, err
	}
	return m.assemble(raw)
}

func (s *store) readSnapshot(ref string) (manifest, error) {
	raw, err := s.readObject(snapshotPrefix, ref)
	if err != nil {
		return manifest{}, err
	}
	m, err := decodeRoot(raw)
	if err != nil {
		return manifest{}, fmt.Errorf("parse managed snapshot: %w", err)
	}
	if m.Rules == "" || m.Previous != "" {
		return manifest{}, errors.New("expected a managed snapshot without a previous reference")
	}
	return m, nil
}

func (s *store) loadSnapshot(ref string) (*model.Config, error) {
	m, err := s.readSnapshot(ref)
	if err != nil {
		return nil, err
	}
	return s.load(&m)
}

// A nil candidate requests migration, not an ordinary Apply.
func (s *store) save(cfg *model.Config) error {
	old, legacy, err := s.readRoot()
	missing := errors.Is(err, os.ErrNotExist)
	if err != nil && !(missing && cfg != nil) {
		return err
	}
	defer s.discardUnpublished(&old)
	if legacy != nil {
		return s.saveLegacy(cfg, legacy)
	}
	if !missing {
		return s.saveManaged(cfg, &old)
	}
	// No known revision can establish that pre-existing objects are obsolete.
	next, rules, err := encodeCandidate(cfg)
	if err != nil {
		return err
	}
	if err := s.openObjects(true); err != nil {
		return err
	}
	if err := s.putObject(objectName(rulesPrefix, next.Rules), rules); err != nil {
		return err
	}
	return s.commit(&next)
}

func (s *store) saveManaged(cfg *model.Config, old *manifest) error {
	var next manifest
	var rules []byte
	var groups []model.Group
	var same bool
	if cfg != nil {
		var err error
		next, rules, err = encodeCandidate(cfg)
		if err != nil {
			return err
		}
		same, err = sameRevision(old, &next)
		if err != nil {
			return err
		}
		groups = cfg.Groups
	}
	if err := s.checkCurrent(old, next.Rules, groups, same); err != nil {
		return err
	}
	if cfg == nil || same {
		if err := s.confirm(); err != nil {
			return err
		}
		// If history is missing or damaged we cannot prove which persistent
		// objects to retain. The previous endpoint still reports corruption.
		// An unrelated history error must not prevent confirming the root.
		if old.Previous != "" {
			if previousRules, err := s.checkPrevious(old); err == nil {
				s.cleanup(old, previousRules)
				return nil
			}
		}
		s.cleanup(nil, "")
		return nil
	}
	if old.Rules != next.Rules {
		if err := s.putObject(objectName(rulesPrefix, next.Rules), rules); err != nil {
			return err
		}
	}
	previous, err := s.putSnapshot(old)
	if err != nil {
		return err
	}
	next.Previous = previous
	if err := s.commit(&next); err != nil {
		return err
	}
	s.cleanup(&next, old.Rules)
	return nil
}

func (s *store) checkCurrent(old *manifest, candidateRules string, groups []model.Group, same bool) error {
	if old.Rules != candidateRules {
		_, err := s.load(old)
		return err
	}
	if err := s.verifyRules(old.Rules); err != nil || same {
		return err
	}
	// Both revisions have the same encoded groups. Validate the existing
	// settings against them without building another group tree.
	cfg, err := old.decodeSettings()
	if err != nil {
		return err
	}
	cfg.Defaults() // Apply defaults before borrowing the candidate's groups.
	cfg.Groups = groups
	return cfg.Validate()
}

func (s *store) checkPrevious(old *manifest) (string, error) {
	if old.Previous == "" {
		return "", nil
	}
	prev, err := s.readSnapshot(old.Previous)
	if err != nil {
		return "", err
	}
	// The snapshot and its rules were validated when published. Verify the
	// exact bytes rather than assembling a revision about to be retired.
	if prev.Rules != old.Rules {
		if err := s.verifyRules(prev.Rules); err != nil {
			return "", err
		}
	}
	return prev.Rules, nil
}

func (s *store) saveLegacy(cfg *model.Config, legacy []byte) error {
	current, err := parseLegacy(legacy)
	if err != nil {
		return err
	}
	previous, err := readFile(s.dir, s.name+".previous")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("rollback snapshot could not be read: %w", err)
	}
	migrate := cfg == nil
	if migrate {
		cfg = current
	}
	next, rules, err := encodeCandidate(cfg)
	if err != nil {
		return err
	}
	prior := current
	if !migrate {
		old, _, err := splitConfig(current)
		if err != nil {
			return err
		}
		migrate, err = sameRevision(&old, &next)
		if err != nil {
			return err
		}
	}
	if migrate {
		prior = nil
		if previous != nil {
			prior, err = decodeLegacySnapshot(previous)
			if err != nil {
				return fmt.Errorf("parse legacy previous configuration: %w", err)
			}
		}
	}
	if err := s.openObjects(true); err != nil {
		return err
	}
	if err := s.putObject(objectName(backupPrefix, digest(legacy)), legacy); err != nil {
		return err
	}
	if previous != nil && !bytes.Equal(legacy, previous) {
		if err := s.putObject(objectName(previousBackup, digest(previous)), previous); err != nil {
			return err
		}
	}
	if err := s.putObject(objectName(rulesPrefix, next.Rules), rules); err != nil {
		return err
	}
	var priorRules string
	if prior != nil {
		m, raw, err := splitConfig(prior)
		if err != nil {
			return err
		}
		priorRules = m.Rules
		if m.Rules != next.Rules {
			if err := s.putObject(objectName(rulesPrefix, m.Rules), raw); err != nil {
				return err
			}
		}
		next.Previous, err = s.putSnapshot(&m)
		if err != nil {
			return err
		}
	}
	if err := s.commit(&next); err != nil {
		return err
	}
	s.cleanup(&next, priorRules)
	return nil
}

func encodeCandidate(cfg *model.Config) (manifest, []byte, error) {
	// Validate canonicalizes legacy connections in place. Clone that slice
	// rather than round-tripping the entire live model, including its rules.
	checked := *cfg
	checked.Connections = slices.Clone(cfg.Connections)
	if err := checked.Validate(); err != nil {
		return manifest{}, nil, err
	}
	return splitConfig(&checked)
}

func sameRevision(a, b *manifest) (bool, error) {
	if a.Rules != b.Rules {
		return false, nil
	}
	x, err := yaml.Marshal(&a.Settings)
	if err != nil {
		return false, err
	}
	y, err := yaml.Marshal(&b.Settings)
	return bytes.Equal(x, y), err
}

func (s *store) putSnapshot(m *manifest) (string, error) {
	snapshot := *m
	snapshot.Previous = ""
	raw, err := yaml.Marshal(&snapshot)
	if err != nil {
		return "", err
	}
	ref := digest(raw)
	return ref, s.putObject(objectName(snapshotPrefix, ref), raw)
}

func (s *store) commit(m *manifest) error {
	raw, err := yaml.Marshal(m)
	if err != nil {
		return err
	}
	tmp, err := s.stage(raw, stageRoot, syncRootFile)
	if err != nil {
		return err
	}
	defer func() {
		if tmp != "" {
			s.unlinkObject(tmp)
		}
	}()
	// First persist every object and the directory entry for a new store. A
	// crash may expose either root after rename, but both must be readable.
	if err := s.sync(s.objects, syncObjects); err != nil {
		return err
	}
	if err := s.sync(s.dir, prepareRoot); err != nil {
		return err
	}
	if err := s.before(renameRoot); err != nil {
		return err
	}
	if err := unix.Renameat(int(s.objects.Fd()), tmp, int(s.dir.Fd()), s.name); err != nil {
		return &os.LinkError{Op: "rename", Old: filepath.Join(s.objects.Name(), tmp), New: filepath.Join(s.dir.Name(), s.name), Err: err}
	}
	// Either root can survive a crash until the directory sync succeeds.
	// From this point on the published objects belong to those revisions.
	tmp = ""
	s.unpublished = nil
	return s.confirm()
}

func (s *store) confirm() error {
	if err := s.sync(s.dir, syncRoot); err != nil {
		return fmt.Errorf("%w: %w", ErrDurabilityUncertain, err)
	}
	return nil
}
