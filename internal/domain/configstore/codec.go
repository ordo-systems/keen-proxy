package configstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"gopkg.in/yaml.v3"
)

const diskSchema = 2

// A manifest is a complete revision when assembled with its rules object. A
// snapshot uses the same encoding, but cannot itself reference a predecessor.
// A digest is both the integrity check and the identifier within its kind.
type manifest struct {
	SchemaVersion int       `yaml:"schema_version"`
	Settings      yaml.Node `yaml:"settings"`
	Rules         string    `yaml:"rules"`
	Previous      string    `yaml:"previous,omitempty"`
}

// encode serializes a manifest as stored YAML. Snapshot callers clear Previous
// on a shallow copy first so the original manifest is not mutated.
func (m *manifest) encode() ([]byte, error) {
	return yaml.Marshal(m)
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func validDigest(s string) bool {
	return len(s) == 2*sha256.Size && lowerHex(s)
}

func lowerHex(s string) bool {
	for i := range len(s) {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func decodeYAML(raw []byte, dst any) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return errors.New("expected exactly one YAML document")
	}
	return nil
}

func yamlMapping(raw []byte) (*yaml.Node, error) {
	var doc yaml.Node
	if err := decodeYAML(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode || doc.Content[0].ShortTag() != "!!map" {
		return nil, errors.New("expected a YAML mapping")
	}
	return doc.Content[0], nil
}

// decodeRoot recognizes legacy version 1 (including an omitted version),
// returning an empty manifest in that case. model.Parse owns the legacy body.
func decodeRoot(raw []byte) (manifest, error) {
	var doc yaml.Node
	if err := decodeYAML(raw, &doc); err != nil {
		return manifest{}, err
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return manifest{}, nil // Let model.Parse accept or reject a legacy document.
	}
	root := doc.Content[0]
	var version *yaml.Node
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Value == "schema_version" {
			if version != nil || root.Content[i].ShortTag() != "!!str" {
				return manifest{}, errors.New("invalid or duplicate schema_version")
			}
			version = root.Content[i+1]
		}
	}
	if version == nil {
		return manifest{}, nil
	}
	var n int
	if version.Decode(&n) != nil {
		return manifest{}, nil // model.Parse owns legacy type and value validation.
	}
	switch n {
	case 0, 1: // The logical model treats an explicit legacy zero as unset.
		return manifest{}, nil
	case diskSchema:
		if version.Kind != yaml.ScalarNode || version.ShortTag() != "!!int" || root.ShortTag() != "!!map" {
			return manifest{}, errors.New("managed schema_version must be an explicit integer")
		}
		return parseManifest(root)
	default:
		return manifest{}, fmt.Errorf("unsupported configuration schema_version %d", n)
	}
}

// stringScalar reports whether node is a YAML string scalar, the only shape
// accepted for manifest field names and references.
func stringScalar(node *yaml.Node) bool {
	return node.Kind == yaml.ScalarNode && node.ShortTag() == "!!str"
}

func parseManifest(root *yaml.Node) (manifest, error) {
	m := manifest{SchemaVersion: diskSchema}
	for i := 0; i < len(root.Content); i += 2 {
		key, value := root.Content[i], root.Content[i+1]
		if !stringScalar(key) {
			return manifest{}, errors.New("expected a configuration field name")
		}
		switch key.Value {
		case "schema_version": // Checked by decodeRoot.
		case "settings":
			if m.Settings.Kind != 0 || value.Kind != yaml.MappingNode || value.ShortTag() != "!!map" {
				return manifest{}, errors.New("invalid or duplicate settings mapping")
			}
			for j := 0; j < len(value.Content); j += 2 {
				k := value.Content[j]
				if !stringScalar(k) || k.Value == "groups" || k.Value == "schema_version" {
					return manifest{}, errors.New("settings cannot contain groups, schema_version or non-field keys")
				}
			}
			m.Settings = *value
		case "rules", "previous":
			ref := &m.Rules
			if key.Value == "previous" {
				ref = &m.Previous
			}
			if *ref != "" || !stringScalar(value) || !validDigest(value.Value) {
				return manifest{}, fmt.Errorf("invalid or duplicate %s reference", key.Value)
			}
			*ref = value.Value
		default:
			return manifest{}, fmt.Errorf("unknown configuration field %q", key.Value)
		}
	}
	if m.Settings.Kind == 0 || m.Rules == "" {
		return manifest{}, errors.New("configuration requires settings and a rules reference")
	}
	return m, nil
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

func splitConfig(cfg *model.Config) (manifest, []byte, error) {
	if cfg.SchemaVersion != 0 && cfg.SchemaVersion != 1 {
		return manifest{}, nil, fmt.Errorf("unsupported logical schema_version %d", cfg.SchemaVersion)
	}
	settings := *cfg
	settings.Groups = nil
	raw, err := settings.Marshal()
	if err != nil {
		return manifest{}, nil, err
	}
	node, err := yamlMapping(raw)
	if err != nil {
		return manifest{}, nil, err
	}
	fields := node.Content[:0]
	for i := 0; i < len(node.Content); i += 2 {
		if key := node.Content[i].Value; key != "groups" && key != "schema_version" {
			fields = append(fields, node.Content[i:i+2]...)
		}
	}
	clear(node.Content[len(fields):])
	node.Content = fields
	rules, err := yaml.Marshal(cfg.Groups)
	if err != nil {
		return manifest{}, nil, err
	}
	return manifest{SchemaVersion: diskSchema, Settings: *node, Rules: digest(rules)}, rules, nil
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

func (m *manifest) decodeSettings() (*model.Config, error) {
	raw, err := yaml.Marshal(&m.Settings)
	if err != nil {
		return nil, err
	}
	var cfg model.Config
	if err := decodeYAML(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse settings: %w", err)
	}
	return &cfg, nil
}

func (m *manifest) assemble(rules []byte) (*model.Config, error) {
	cfg, err := m.decodeSettings()
	if err != nil {
		return nil, err
	}
	var groups []*model.Group
	if err := decodeYAML(rules, &groups); err != nil {
		return nil, fmt.Errorf("parse rules: %w", err)
	}
	if groups == nil {
		return nil, errors.New("rules must be a YAML sequence (use [] for no groups)")
	}
	cfg.Groups = make([]model.Group, len(groups))
	for i, g := range groups {
		if g == nil {
			return nil, fmt.Errorf("rules group %d must be a YAML mapping", i)
		}
		cfg.Groups[i] = *g
	}
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}
