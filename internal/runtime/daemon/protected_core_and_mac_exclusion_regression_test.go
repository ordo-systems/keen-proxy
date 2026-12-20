package daemon

import (
	"bytes"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
)

func TestProtectedCorePreparationFailuresRegression(t *testing.T) {
	for _, tt := range []struct {
		name        string
		badMemory   bool
		blockWrite  bool
		wantStage   string
		wantDecoded bool
	}{
		{name: "invalid memory stops before dependency publication", badMemory: true, wantStage: "system.memory_limit_mib: value cannot be applied"},
		{name: "rule set write error takes precedence over decoding", blockWrite: true, wantStage: "publish rule sets"},
		{name: "decode error retains pending dependencies", wantStage: "sing-box apply", wantDecoded: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			previous := &model.Config{Revision: "accepted"}
			draft := &model.Config{Revision: "draft"}
			if tt.badMemory {
				draft.System.MemoryLimitMiB = new(model.MemoryLimitMiB(0))
			}
			// A regular parent file makes MkdirAll fail without relying on UID.
			dir := t.TempDir()
			if tt.blockWrite {
				blocker := filepath.Join(dir, "blocker")
				if err := os.WriteFile(blocker, []byte("fixture"), 0o600); err != nil {
					t.Fatal(err)
				}
				dir = filepath.Join(blocker, "rules")
			}
			var logs bytes.Buffer
			limit := debug.SetMemoryLimit(-1)
			t.Cleanup(func() {
				if debug.SetMemoryLimit(-1) != limit {
					debug.SetMemoryLimit(limit)
				}
			})
			d := &Daemon{
				cfg:           previous,
				opt:           Options{RuleSetDir: dir},
				log:           slog.New(slog.NewTextHandler(&logs, nil)),
				domainRuntime: domainRuntime{domains: domaincache.New(time.Now)},
				apply: applyRuntime{
					memoryDefault: limit,
					memoryActive:  limit,
					coreRestarted: true,
				},
				interceptionRuntime: interceptionRuntime{
					planPending:            true,
					dnsResumeAfterFirewall: true,
				},
			}
			d.live.Store(previous)
			oldMatcher := compile.NewDNSFallbackMatcher(previous)
			d.domainFallback.Store(oldMatcher)
			oldFake := &fakeIPState{}
			d.fakeIP.Store(oldFake)
			oldMetadata := &routeMetadata{cfg: previous}
			d.apply.activeRouteMetadata.Store(oldMetadata)
			d.resetDomainGeneration()
			oldGeneration := d.domainGeneration.Load()
			t.Cleanup(func() { d.domainGeneration.Load().cancel() })
			d.dnsAdmission.Resume()
			t.Cleanup(d.dnsAdmission.Suspend)

			// Invalid JSON prevents construction or startup even if a preceding
			// rejection is accidentally bypassed.
			const name, contents = "fixture.json", `{"version":3,"rules":[]}`
			out := compile.Output{SingBox: []byte("{"), RuleSets: map[string][]byte{name: []byte(contents)}}
			memoryStaged := false
			d.mu.Lock()
			restarted, err := d.applyProtectedCoreLocked(t.Context(), previous, draft, out, false, startupTiming{log: d.log}, &memoryStaged)
			d.mu.Unlock()
			var stage *configStageError
			if restarted || !errors.As(err, &stage) || stage.reason != tt.wantStage {
				t.Fatalf("core = (%t, %v), want no restart and stage %q", restarted, err, tt.wantStage)
			}
			if errors.Is(err, ErrEngineApply) != tt.wantDecoded || errors.Is(err, errMemoryLimit) != tt.badMemory {
				t.Errorf("error classification = %v, want engine stage = %t and memory rejection = %t", err, tt.wantDecoded, tt.badMemory)
			}
			var pathErr *fs.PathError
			if tt.blockWrite && (!errors.As(err, &pathErr) || pathErr.Path != filepath.Dir(dir)) {
				t.Errorf("rule set stage lost the private filesystem error: %v", err)
			}
			if tt.wantDecoded && !strings.HasPrefix(err.Error(), "sing-box configuration:") {
				t.Errorf("core did not reach config decoding: %v", err)
			}
			if d.live.Load() != previous || d.domainFallback.Load() != oldMatcher ||
				d.apply.activeRouteMetadata.Load() != oldMetadata || d.apply.memoryActive != limit || debug.SetMemoryLimit(-1) != limit {
				t.Error("failed core Apply changed the accepted configuration, DNS matcher, route metadata, or memory budget")
			}
			if tt.badMemory {
				if memoryStaged || d.dependenciesPending || d.cfg != previous || d.fakeIP.Load() != oldFake ||
					!d.dnsResumeAfterFirewall || !d.planPending || !d.apply.coreRestarted || oldGeneration.ctx.Err() != nil {
					t.Fatal("memory rejection disturbed the active core or its dependencies")
				}
			} else if !memoryStaged || !d.dependenciesPending || d.cfg != draft || d.fakeIP.Load() != nil ||
				d.dnsResumeAfterFirewall || d.planPending || d.apply.coreRestarted || oldGeneration.ctx.Err() == nil {
				t.Fatal("late failure did not leave the staged dependencies fenced for recovery")
			}

			raw, readErr := os.ReadFile(filepath.Join(dir, name))
			if tt.wantDecoded && (readErr != nil || string(raw) != contents) {
				t.Errorf("configuration decoding preceded publishing its rule set: %q, %v", raw, readErr)
			}
			if tt.badMemory && !errors.Is(readErr, fs.ErrNotExist) {
				t.Errorf("memory rejection published a rule set: %q, %v", raw, readErr)
			}
			corePhases := strings.Count(logs.String(), `phase="sing-box apply"`)
			if tt.wantDecoded && (corePhases != 2 || !protectedCoreFinished(logs.String(), "ok=false")) {
				t.Errorf("decode failure is missing its start/failure diagnostics: %s", logs.String())
			} else if !tt.wantDecoded && corePhases != 0 {
				t.Errorf("core reported a start phase before dependency preparation succeeded: %s", logs.String())
			}
		})
	}
}

func protectedCoreFinished(log, outcome string) bool {
	for line := range strings.SplitSeq(log, "\n") {
		if strings.Contains(line, "startup phase finished") && strings.Contains(line, `phase="sing-box apply"`) &&
			strings.HasSuffix(line, " "+outcome) {
			return true
		}
	}
	return false
}

func TestMACOnlyOffExclusionTransitionsRegression(t *testing.T) {
	off := model.Client{MAC: "02:1a:2b:3c:4d:5e", Mode: model.ModeOff}
	same := model.Client{MAC: "02-1A-2B-3C-4D-5E", Mode: model.ModeOff, Name: "Renamed device"}
	other := model.Client{MAC: "02:1a:2b:3c:4d:5f", Mode: model.ModeOff}
	static := model.Client{MAC: off.MAC, Mode: model.ModeOff, IP: "192.0.2.10"}
	split := model.Client{MAC: off.MAC, Mode: model.ModeSplit}
	invalid := model.Client{MAC: "not-a-mac", Mode: model.ModeOff}
	for _, tt := range []struct {
		name   string
		before []model.Client
		after  []model.Client
		want   bool
	}{
		{name: "nothing to refresh", after: []model.Client{}},
		{name: "new MAC without prior config", after: []model.Client{off}, want: true},
		{name: "identical clients", before: []model.Client{off}, after: []model.Client{off}},
		{name: "same identity despite formatting and metadata", before: []model.Client{off}, after: []model.Client{same}},
		{name: "prior Off removed", before: []model.Client{off}},
		{name: "prior Off switches to static IP", before: []model.Client{off}, after: []model.Client{static}},
		{name: "prior Off switches to split", before: []model.Client{off}, after: []model.Client{split}},
		{name: "new static Off never needs ARP", before: []model.Client{other}, after: []model.Client{static}},
		{name: "new split without IP never needs ARP", before: []model.Client{other}, after: []model.Client{split}},
		{name: "static Off now needs ARP", before: []model.Client{static}, after: []model.Client{off}, want: true},
		{name: "split now needs ARP", before: []model.Client{split}, after: []model.Client{off}, want: true},
		{name: "invalid entry is not an identity", before: []model.Client{off}, after: []model.Client{invalid}},
		{name: "invalid prior entry cannot satisfy new request", before: []model.Client{invalid}, after: []model.Client{off}, want: true},
		{name: "unchanged first identity does not hide a new one", before: []model.Client{off}, after: []model.Client{same, other}, want: true},
		{name: "reordered exclusions introduce no new identity", before: []model.Client{off, other}, after: []model.Client{other, same}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var previous *model.Config
			if tt.before != nil {
				previous = &model.Config{Clients: tt.before}
			}
			if got := addsMACOnlyOff(previous, tt.after); got != tt.want {
				t.Errorf("requires fresh ARP = %t, want %t", got, tt.want)
			}
		})
	}
}
