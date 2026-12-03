package api

import (
	"bytes"
	"fmt"
	"io"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"gopkg.in/yaml.v3"
)

const portableSchemaVersion = 2

// backupHeader inspects the same YAML tree as the known-fields decoder.
// This keeps v2's explicit integer version and inline groups distinct from
// YAML scalar coercion, null entries, and headers inherited through merges.
type backupHeader struct {
	seen           bool
	integerVersion bool
	groupCount     int
}

func (h *backupHeader) UnmarshalYAML(n *yaml.Node) error {
	// The inline hook can also run on merged mappings; inspect only the root.
	if h.seen {
		return nil
	}
	h.seen = true
	h.groupCount = -1
	for i := 0; i < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" {
			continue
		}
		switch key.Value {
		case "schema_version":
			h.integerVersion = value.Kind == yaml.ScalarNode && value.ShortTag() == "!!int"
		case "groups":
			if value.Kind == yaml.SequenceNode && value.ShortTag() == "!!seq" {
				h.groupCount = len(value.Content)
			}
		}
	}
	return nil
}

// parseYAMLBackup accepts only self-contained YAML and returns an assembled
// config for the JSON draft, never resolving references through disk storage.
func parseYAMLBackup(raw []byte) (*model.Config, error) {
	var input struct {
		model.Config `yaml:",inline"`
		Header       backupHeader `yaml:",inline"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&input); err != nil {
		return nil, fmt.Errorf("parse configuration: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("expected exactly one YAML document")
	}

	c := &input.Config
	switch c.SchemaVersion {
	case 0, 1: // Legacy backups may omit the schema version.
	case portableSchemaVersion:
		if !input.Header.integerVersion {
			return nil, fmt.Errorf("schema_version: portable backups require an explicit integer")
		}
		if input.Header.groupCount != len(c.Groups) {
			return nil, fmt.Errorf("groups: portable backups require an inline sequence of groups")
		}
		c.SchemaVersion = 1
	default:
		return nil, fmt.Errorf("schema_version: versions 1 and 2 are supported, got %d", c.SchemaVersion)
	}
	c.Defaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}
