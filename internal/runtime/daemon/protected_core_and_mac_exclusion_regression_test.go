package daemon

import (
	"bytes"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
				require.NoError(t, os.WriteFile(blocker, []byte("fixture"), 0o600))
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
			require.False(t, restarted, "core restarted on failure: %v", err)
			require.ErrorAs(t, err, &stage, "core error missing stage")
			require.Equal(t, tt.wantStage, stage.reason, "core stage reason")
			if tt.wantDecoded {
				assert.ErrorIs(t, err, ErrEngineApply, "error classification")
			} else {
				assert.NotErrorIs(t, err, ErrEngineApply, "error classification")
			}
			if tt.badMemory {
				assert.ErrorIs(t, err, errMemoryLimit, "error classification")
			} else {
				assert.NotErrorIs(t, err, errMemoryLimit, "error classification")
			}
			if tt.blockWrite {
				var pathErr *fs.PathError
				if assert.ErrorAs(t, err, &pathErr, "rule set stage lost the private filesystem error") {
					assert.Equal(t, filepath.Dir(dir), pathErr.Path, "rule set stage lost the private filesystem error")
				}
			}
			if tt.wantDecoded {
				assert.True(t, strings.HasPrefix(err.Error(), "sing-box configuration:"), "core did not reach config decoding: %v", err)
			}
			assert.Same(t, previous, d.live.Load(), "failed core Apply changed the accepted configuration")
			assert.Same(t, oldMatcher, d.domainFallback.Load(), "failed core Apply changed the DNS matcher")
			assert.Same(t, oldMetadata, d.apply.activeRouteMetadata.Load(), "failed core Apply changed the route metadata")
			assert.Equal(t, limit, d.apply.memoryActive, "failed core Apply changed the active memory budget")
			assert.Equal(t, limit, debug.SetMemoryLimit(-1), "failed core Apply changed the runtime memory budget")
			if tt.badMemory {
				require.False(t, memoryStaged, "memory rejection disturbed memoryStaged")
				require.False(t, d.dependenciesPending, "memory rejection disturbed dependenciesPending")
				require.Same(t, previous, d.cfg, "memory rejection disturbed active cfg")
				require.Same(t, oldFake, d.fakeIP.Load(), "memory rejection disturbed fakeIP")
				require.True(t, d.dnsResumeAfterFirewall, "memory rejection disturbed dnsResumeAfterFirewall")
				require.True(t, d.planPending, "memory rejection disturbed planPending")
				require.True(t, d.apply.coreRestarted, "memory rejection disturbed coreRestarted")
				require.NoError(t, oldGeneration.ctx.Err(), "memory rejection canceled domain generation")
			} else {
				require.True(t, memoryStaged, "late failure did not keep memoryStaged")
				require.True(t, d.dependenciesPending, "late failure did not keep dependenciesPending")
				require.Same(t, draft, d.cfg, "late failure did not keep staged cfg")
				require.Nil(t, d.fakeIP.Load(), "late failure did not clear fakeIP")
				require.False(t, d.dnsResumeAfterFirewall, "late failure did not clear dnsResumeAfterFirewall")
				require.False(t, d.planPending, "late failure did not clear planPending")
				require.False(t, d.apply.coreRestarted, "late failure did not clear coreRestarted")
				require.Error(t, oldGeneration.ctx.Err(), "late failure did not cancel old domain generation")
			}

			raw, readErr := os.ReadFile(filepath.Join(dir, name))
			if tt.wantDecoded {
				assert.NoError(t, readErr, "configuration decoding preceded publishing its rule set")
				assert.Equal(t, contents, string(raw), "configuration decoding preceded publishing its rule set")
			}
			if tt.badMemory {
				assert.ErrorIs(t, readErr, fs.ErrNotExist, "memory rejection published a rule set: %q", raw)
			}
			corePhases := strings.Count(logs.String(), `phase="sing-box apply"`)
			if tt.wantDecoded {
				assert.Equal(t, 2, corePhases, "decode failure is missing its start/failure diagnostics: %s", logs.String())
				assert.True(t, protectedCoreFinished(logs.String(), "ok=false"), "decode failure is missing its start/failure diagnostics: %s", logs.String())
			} else {
				assert.Zero(t, corePhases, "core reported a start phase before dependency preparation succeeded: %s", logs.String())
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
			assert.Equal(t, tt.want, addsMACOnlyOff(previous, tt.after), "requires fresh ARP")
		})
	}
}
