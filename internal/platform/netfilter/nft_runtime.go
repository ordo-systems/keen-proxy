package netfilter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

const (
	nativeNFTTable   = "keenproxy"
	nativeNFTComment = "keenproxy-managed-v1"
)

// ErrNFTForeignTable means the reserved table name is in use without our ownership marker.
var ErrNFTForeignTable = errors.New("nft table ip " + nativeNFTTable + " is not owned by KeenProxy")

type nftLiveTable struct {
	Family, Name string
	Handle       uint64
	Comment      *string
	Flags        json.RawMessage
}

type nftTableID struct{ family, name string }

var nativeNFTID = nftTableID{"ip", nativeNFTTable}

type nftTables map[nftTableID]nftLiveTable

func (tables nftTables) requireScopeAbsent() error {
	if _, found := tables[nftTableID{"ip", scopeTable}]; found {
		return fmt.Errorf("nftables backend cannot run while nft table ip %s exists", scopeTable)
	}
	return nil
}

// nftObjects decodes one nft JSON document, rejecting missing or ambiguous object envelopes.
func (f *Firewall) nftObjects(ctx context.Context, args ...string) ([]map[string]json.RawMessage, error) {
	raw, err := f.captureNFT(ctx, append([]string{"-j", "-a"}, args...)...)
	if err != nil {
		return nil, err
	}
	var result struct {
		NFTables []map[string]json.RawMessage
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("%w: %w", errNFTUnsupportedOutput, err)
	}
	if result.NFTables == nil {
		return nil, fmt.Errorf("%w: missing nftables array", errNFTUnsupportedOutput)
	}
	for _, obj := range result.NFTables {
		if len(obj) != 1 {
			return nil, fmt.Errorf("%w: invalid object envelope", errNFTUnsupportedOutput)
		}
		if meta := obj["metainfo"]; meta != nil {
			var info struct {
				Schema int `json:"json_schema_version"`
			}
			if err := json.Unmarshal(meta, &info); err != nil || info.Schema != 1 {
				return nil, fmt.Errorf("%w: unsupported schema version", errNFTUnsupportedOutput)
			}
		}
	}
	return result.NFTables, nil
}

func (f *Firewall) captureNFT(ctx context.Context, args ...string) ([]byte, error) {
	runner, ok := f.Run.(interface {
		Capture(context.Context, string, ...string) ([]byte, error)
	})
	if !ok {
		return nil, errors.New("firewall runner cannot capture nft output")
	}
	return runner.Capture(ctx, "nft", args...)
}

// nftInventory distinguishes absence from an execution failure without relying
// on a command's exit code or diagnostics for "no such table".
func (f *Firewall) nftInventory(ctx context.Context) (nftTables, error) {
	objects, err := f.nftObjects(ctx, "list", "tables")
	if err != nil {
		return nil, fmt.Errorf("list nft tables: %w", err)
	}
	tables := make(nftTables, len(objects))
	for _, obj := range objects {
		if obj["metainfo"] != nil {
			continue
		}
		var got nftLiveTable
		if err := json.Unmarshal(obj["table"], &got); err != nil {
			return nil, fmt.Errorf("%w: invalid table inventory: %w", errNFTUnsupportedOutput, err)
		}
		id := nftTableID{got.Family, got.Name}
		if _, duplicate := tables[id]; duplicate || got.Name == "" || got.Family == "" {
			return nil, fmt.Errorf("%w: invalid nft table inventory entry", errNFTUnsupportedOutput)
		}
		tables[id] = got
	}
	return tables, nil
}

func (f *Firewall) checkNFTOwnership(ctx context.Context, table nftLiveTable) error {
	if table.Handle == 0 {
		return fmt.Errorf("%w: unusable nft table ip %s handle", errNFTUnsupportedOutput, nativeNFTTable)
	}
	if table.Comment != nil {
		if *table.Comment == nativeNFTComment {
			return nil
		}
		return ErrNFTForeignTable
	}

	// Older nft versions (including 1.0.6) omit table comments from JSON.
	return f.checkNFTTextOwnership(ctx, table.Handle)
}

// checkNFTTextOwnership accepts only a table-level ownership marker, tied to
// the same handle when this check accompanies a JSON snapshot.
func (f *Firewall) checkNFTTextOwnership(ctx context.Context, wantHandle uint64) error {
	raw, err := f.captureNFT(ctx, "-a", "list", "table", "ip", nativeNFTTable)
	if err != nil {
		return fmt.Errorf("inspect nft table ownership: %w", err)
	}
	header, rest, _ := strings.Cut(strings.TrimSpace(string(raw)), "\n")
	handleText, found := strings.CutPrefix(header, "table ip "+nativeNFTTable+" { # handle ")
	handle, err := strconv.ParseUint(handleText, 10, 64)
	if !found || err != nil || handle == 0 || wantHandle != 0 && handle != wantHandle {
		return errors.New("nft table changed or its ownership could not be verified")
	}
	for line := range strings.SplitSeq(rest, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "", strings.HasPrefix(line, "flags "):
			continue
		case line == `comment "`+nativeNFTComment+`"`:
			return nil
		default:
			return ErrNFTForeignTable
		}
	}
	return ErrNFTForeignTable
}

// NFTTablePresent verifies whether the owned native table exists without
// requiring JSON support on systems using the legacy iptables backend.
func (f *Firewall) NFTTablePresent(ctx context.Context) (bool, error) {
	raw, err := f.captureNFT(ctx, "list", "tables")
	if err != nil {
		return false, fmt.Errorf("list nft tables: %w", err)
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if strings.TrimSpace(line) == "table ip "+nativeNFTTable {
			err := f.checkNFTTextOwnership(ctx, 0)
			return err == nil, err
		}
	}
	return false, nil
}

// PreflightNFT verifies fw4, ownership, the exact replacement, and any required
// TPROXY capability without altering the installed rules.
func (f *Firewall) PreflightNFT(ctx context.Context, p Plan) error {
	_, err := f.checkedNFTBatch(ctx, p)
	return err
}

func (f *Firewall) checkedNFTBatch(ctx context.Context, p Plan) (string, error) {
	batch, err := p.NFTBatch()
	if err != nil {
		return "", err
	}
	tables, err := f.nftInventory(ctx)
	if err != nil {
		return "", err
	}
	if err := tables.requireScopeAbsent(); err != nil {
		return "", err
	}
	if _, fw4 := tables[nftTableID{"inet", "fw4"}]; !fw4 {
		return "", errors.New("nftables backend requires the OpenWrt inet fw4 table")
	}
	if table, present := tables[nativeNFTID]; present {
		if err := f.checkNFTOwnership(ctx, table); err != nil {
			return "", err
		}
		// The renderer creates the table exclusively. A same-name foreign
		// replacement between discovery and commit cannot be deleted by name.
		batch = deleteNFTTable(table.Handle) + batch
	}
	if err := f.Run.Run(ctx, batch, "nft", "-c", "-f", "-"); err != nil {
		return "", fmt.Errorf("validate nftables firewall: %w", err)
	}
	if p.Mode == model.InterceptTProxy && !strings.Contains(batch, " tproxy to ") {
		// Inactive sources or ingress can leave the actual batch without a
		// TPROXY expression. Exercise it in the same chain, for dry-run only.
		probe := batch + fmt.Sprintf("add rule ip %s udp_tproxy meta l4proto udp tproxy to 127.0.0.1:%d meta mark set meta mark | %#x accept\n",
			nativeNFTTable, p.UDPPort, p.FWMark)
		if err := f.Run.Run(ctx, probe, "nft", "-c", "-f", "-"); err != nil {
			return "", fmt.Errorf("validate nftables TPROXY capability: %w", err)
		}
	}
	return batch, nil
}

func (f *Firewall) applyNFT(ctx context.Context, p Plan) error {
	batch, err := f.checkedNFTBatch(ctx, p)
	if err != nil {
		return err
	}
	if err := f.Run.Run(ctx, batch, "nft", "-f", "-"); err != nil {
		return fmt.Errorf("apply nftables firewall: %w", err)
	}
	return nil
}

// RemoveNFT removes only the ownership-checked native table without requiring
// a plan, including when fw4 has already been stopped.
func (f *Firewall) RemoveNFT(ctx context.Context) error {
	tables, err := f.nftInventory(ctx)
	table, present := tables[nativeNFTID]
	if err != nil || !present {
		return err
	}
	if err := f.checkNFTOwnership(ctx, table); err != nil {
		return err
	}
	if err := f.Run.Run(ctx, deleteNFTTable(table.Handle), "nft", "-f", "-"); err != nil {
		return fmt.Errorf("remove nftables firewall: %w", err)
	}
	return nil
}

func deleteNFTTable(handle uint64) string {
	return fmt.Sprintf("delete table ip handle %d\n", handle)
}
