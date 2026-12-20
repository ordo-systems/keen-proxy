package geosrs

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func srsFixture(t *testing.T, domains ...string) []byte {
	t.Helper()
	var out bytes.Buffer
	set := option.PlainRuleSet{Rules: make([]option.HeadlessRule, 0, len(domains))}
	for _, domain := range domains {
		set.Rules = append(set.Rules, option.HeadlessRule{
			Type:           "default",
			DefaultOptions: option.DefaultHeadlessRule{Domain: []string{domain}},
		})
	}
	require.NoError(t, srs.Write(&out, set, 2))
	return out.Bytes()
}

func TestValidDigest(t *testing.T) {
	require.True(t, ValidDigest(strings.Repeat("0123456789abcdef", 4)), "valid 64-char lowercase hex digest rejected")
	for _, bad := range []string{
		"",
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.Repeat("A", 64),
		strings.Repeat("g", 64),
		"../" + strings.Repeat("a", 61),
	} {
		assert.False(t, ValidDigest(bad), "invalid digest %q accepted", bad)
	}
}

func TestValidateAndDigest(t *testing.T) {
	data := srsFixture(t, "one.example", "two.example")
	wantDigest := fmt.Sprintf("%x", sha256.Sum256(data))
	digest, count, err := ValidateAndDigest(data)
	require.NoError(t, err, "ValidateAndDigest valid fixture")
	require.Equal(t, wantDigest, digest)
	require.Equal(t, 2, count)
	_, _, err = ValidateAndDigest([]byte("not valid srs"))
	require.Error(t, err, "malformed SRS bytes accepted")
}

func TestStageOpenAndRetainNativeSRS(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "native-srs")
	data := srsFixture(t, "alpha.example", "beta.example")
	digest, _, err := ValidateAndDigest(data)
	require.NoError(t, err)

	now := time.Now().Truncate(time.Second)
	policyCalls := 0
	policy := func() (map[string]bool, bool) {
		policyCalls++
		return nil, true
	}
	require.NoError(t, StageNativeSRS(dir, digest, data, now, policy), "initial StageNativeSRS")
	require.Equal(t, 1, policyCalls, "policy calls")

	file, err := OpenNativeSRS(dir, digest)
	require.NoError(t, err, "OpenNativeSRS")
	firstInfo, err := file.Stat()
	if err != nil {
		file.Close()
		require.NoError(t, err)
	}
	count, err := ReadRuleCount(file)
	file.Close()
	require.NoError(t, err, "ReadRuleCount")
	require.Equal(t, 2, count, "ReadRuleCount")

	old := now.Add(-48 * time.Hour)
	blob := filepath.Join(dir, digest+".srs")
	require.NoError(t, os.Chtimes(blob, old, old))

	// Duplicate staging refreshes retention without invoking collection policy or replacing the inode.
	require.NoError(t, StageNativeSRS(dir, digest, data, now, policy), "duplicate StageNativeSRS")
	require.Equal(t, 1, policyCalls, "duplicate stage called policy")
	againInfo, err := os.Stat(blob)
	require.NoError(t, err)
	require.True(t, os.SameFile(firstInfo, againInfo), "duplicate stage did not retain inode")
	require.True(t, againInfo.ModTime().Equal(now), "duplicate stage did not refresh mtime: mtime=%v want=%v", againInfo.ModTime(), now)

	// Verify content integrity.
	f2, err := OpenNativeSRS(dir, digest)
	require.NoError(t, err)
	got, err := io.ReadAll(f2)
	f2.Close()
	require.NoError(t, err)
	require.Equal(t, data, got, "stored bytes mismatch")
}

func TestOpenNativeSRSRejectsTamperedSymlinkAndInvalidDigest(t *testing.T) {
	dir := t.TempDir()
	data := srsFixture(t, "secure.example")
	digest, _, err := ValidateAndDigest(data)
	require.NoError(t, err)
	f, err := OpenNativeSRS(dir, "bad")
	require.ErrorIs(t, err, ErrMissing, "invalid digest")
	require.Nil(t, f, "invalid digest")
	require.ErrorIs(t, StageNativeSRS(dir, "bad", data, time.Now(), nil), ErrMissing, "stage invalid digest")

	require.NoError(t, StageNativeSRS(dir, digest, data, time.Now(), nil))
	blob := filepath.Join(dir, digest+".srs")

	// Replace with symlink to valid bytes outside dir: must reject.
	outside := filepath.Join(t.TempDir(), "outside.srs")
	require.NoError(t, os.Rename(blob, outside))
	require.NoError(t, os.Symlink(outside, blob))
	f, err = OpenNativeSRS(dir, digest)
	if f != nil {
		f.Close()
	}
	require.ErrorIs(t, err, ErrMissing, "symlink blob accepted")
	require.Nil(t, f, "symlink blob accepted")

	// Replace with corrupted bytes: must reject.
	require.NoError(t, os.Remove(blob))
	require.NoError(t, os.WriteFile(blob, []byte("corrupted"), 0o600))
	f, err = OpenNativeSRS(dir, digest)
	if f != nil {
		f.Close()
	}
	require.ErrorIs(t, err, ErrMissing, "corrupted blob accepted")
	require.Nil(t, f, "corrupted blob accepted")
}

func TestStageNativeSRSStorageLimit(t *testing.T) {
	dir := t.TempDir()
	filler := filepath.Join(dir, "filler")
	require.NoError(t, os.WriteFile(filler, nil, 0o600))
	require.NoError(t, os.Truncate(filler, StorageLimit))
	data := srsFixture(t, "quota.example")
	digest, _, err := ValidateAndDigest(data)
	require.NoError(t, err)
	require.ErrorIs(t, StageNativeSRS(dir, digest, data, time.Now(), nil), ErrStorageLimit, "stage over limit")
}

func TestCollectNativeSRS(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Truncate(time.Second)
	old := now.Add(-2 * StageLifetime)

	makeDigest := func(ch string) string { return strings.Repeat(ch, 64) }
	kept := makeDigest("1")
	expired := makeDigest("2")
	fresh := makeDigest("3")
	replacing := makeDigest("4")

	writeAt := func(name string, size int, mtime time.Time) {
		t.Helper()
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, bytes.Repeat([]byte("x"), size), 0o600))
		require.NoError(t, os.Chtimes(p, mtime, mtime))
	}

	writeAt(kept+".srs", 10, old)
	writeAt(expired+".srs", 20, old)
	writeAt(fresh+".srs", 30, now)
	writeAt(replacing+".srs", 40, old)
	writeAt(".stage-abandoned", 50, old)
	writeAt("unknown.txt", 60, old)

	// canCollect=false counts everything except replacing and deletes nothing.
	used, err := CollectNativeSRS(dir, replacing, now, map[string]bool{kept: true}, false)
	require.NoError(t, err, "CollectNativeSRS(canCollect=false)")
	require.Equal(t, int64(10+20+30+50+60), used, "used(canCollect=false)")

	// canCollect=true removes expired unreferenced blob and old .stage-* file, keeps unknown.txt, kept, fresh, and replacing.
	used, err = CollectNativeSRS(dir, replacing, now, map[string]bool{kept: true}, true)
	require.NoError(t, err, "CollectNativeSRS(canCollect=true)")
	require.Equal(t, int64(10+30+60), used, "used(canCollect=true)")
	for _, gone := range []string{expired + ".srs", ".stage-abandoned"} {
		_, err := os.Stat(filepath.Join(dir, gone))
		assert.ErrorIs(t, err, os.ErrNotExist, "expected %s to be deleted", gone)
	}
	for _, present := range []string{kept + ".srs", fresh + ".srs", replacing + ".srs", "unknown.txt"} {
		_, err := os.Stat(filepath.Join(dir, present))
		assert.NoError(t, err, "expected %s to remain", present)
	}
}
