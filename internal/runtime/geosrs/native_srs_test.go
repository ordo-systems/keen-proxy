package geosrs

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/option"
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
	if err := srs.Write(&out, set, 2); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestValidDigest(t *testing.T) {
	if !ValidDigest(strings.Repeat("0123456789abcdef", 4)) {
		t.Fatal("valid 64-char lowercase hex digest rejected")
	}
	for _, bad := range []string{
		"",
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.Repeat("A", 64),
		strings.Repeat("g", 64),
		"../" + strings.Repeat("a", 61),
	} {
		if ValidDigest(bad) {
			t.Errorf("invalid digest %q accepted", bad)
		}
	}
}

func TestValidateAndDigest(t *testing.T) {
	data := srsFixture(t, "one.example", "two.example")
	wantDigest := fmt.Sprintf("%x", sha256.Sum256(data))
	digest, count, err := ValidateAndDigest(data)
	if err != nil {
		t.Fatalf("ValidateAndDigest valid fixture: %v", err)
	}
	if digest != wantDigest || count != 2 {
		t.Fatalf("got digest=%q count=%d; want %q, 2", digest, count, wantDigest)
	}
	if _, _, err := ValidateAndDigest([]byte("not valid srs")); err == nil {
		t.Fatal("malformed SRS bytes accepted")
	}
}

func TestStageOpenAndRetainNativeSRS(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "native-srs")
	data := srsFixture(t, "alpha.example", "beta.example")
	digest, _, err := ValidateAndDigest(data)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().Truncate(time.Second)
	policyCalls := 0
	policy := func() (map[string]bool, bool) {
		policyCalls++
		return nil, true
	}
	if err := StageNativeSRS(dir, digest, data, now, policy); err != nil {
		t.Fatalf("initial StageNativeSRS: %v", err)
	}
	if policyCalls != 1 {
		t.Fatalf("policy calls = %d; want 1", policyCalls)
	}

	file, err := OpenNativeSRS(dir, digest)
	if err != nil {
		t.Fatalf("OpenNativeSRS: %v", err)
	}
	firstInfo, err := file.Stat()
	if err != nil {
		file.Close()
		t.Fatal(err)
	}
	count, err := ReadRuleCount(file)
	file.Close()
	if err != nil || count != 2 {
		t.Fatalf("ReadRuleCount = %d, %v; want 2", count, err)
	}

	old := now.Add(-48 * time.Hour)
	blob := filepath.Join(dir, digest+".srs")
	if err := os.Chtimes(blob, old, old); err != nil {
		t.Fatal(err)
	}

	// Duplicate staging refreshes retention without invoking collection policy or replacing the inode.
	if err := StageNativeSRS(dir, digest, data, now, policy); err != nil {
		t.Fatalf("duplicate StageNativeSRS: %v", err)
	}
	if policyCalls != 1 {
		t.Fatalf("duplicate stage called policy (%d total calls)", policyCalls)
	}
	againInfo, err := os.Stat(blob)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(firstInfo, againInfo) || !againInfo.ModTime().Equal(now) {
		t.Fatalf("duplicate stage did not retain inode with refreshed mtime: mtime=%v want=%v", againInfo.ModTime(), now)
	}

	// Verify content integrity.
	f2, err := OpenNativeSRS(dir, digest)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(f2)
	f2.Close()
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("stored bytes mismatch: err=%v", err)
	}
}

func TestOpenNativeSRSRejectsTamperedSymlinkAndInvalidDigest(t *testing.T) {
	dir := t.TempDir()
	data := srsFixture(t, "secure.example")
	digest, _, err := ValidateAndDigest(data)
	if err != nil {
		t.Fatal(err)
	}
	if f, err := OpenNativeSRS(dir, "bad"); !errors.Is(err, ErrMissing) || f != nil {
		t.Fatalf("invalid digest: file=%v err=%v; want ErrMissing", f, err)
	}
	if err := StageNativeSRS(dir, "bad", data, time.Now(), nil); !errors.Is(err, ErrMissing) {
		t.Fatalf("stage invalid digest: %v; want ErrMissing", err)
	}

	if err := StageNativeSRS(dir, digest, data, time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	blob := filepath.Join(dir, digest+".srs")

	// Replace with symlink to valid bytes outside dir: must reject.
	outside := filepath.Join(t.TempDir(), "outside.srs")
	if err := os.Rename(blob, outside); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, blob); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenNativeSRS(dir, digest); !errors.Is(err, ErrMissing) || f != nil {
		if f != nil {
			f.Close()
		}
		t.Fatalf("symlink blob accepted: err=%v", err)
	}

	// Replace with corrupted bytes: must reject.
	if err := os.Remove(blob); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blob, []byte("corrupted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenNativeSRS(dir, digest); !errors.Is(err, ErrMissing) || f != nil {
		if f != nil {
			f.Close()
		}
		t.Fatalf("corrupted blob accepted: err=%v", err)
	}
}

func TestStageNativeSRSStorageLimit(t *testing.T) {
	dir := t.TempDir()
	filler := filepath.Join(dir, "filler")
	if err := os.WriteFile(filler, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filler, StorageLimit); err != nil {
		t.Fatal(err)
	}
	data := srsFixture(t, "quota.example")
	digest, _, err := ValidateAndDigest(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := StageNativeSRS(dir, digest, data, time.Now(), nil); !errors.Is(err, ErrStorageLimit) {
		t.Fatalf("stage over limit = %v; want ErrStorageLimit", err)
	}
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
		if err := os.WriteFile(p, bytes.Repeat([]byte("x"), size), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}

	writeAt(kept+".srs", 10, old)
	writeAt(expired+".srs", 20, old)
	writeAt(fresh+".srs", 30, now)
	writeAt(replacing+".srs", 40, old)
	writeAt(".stage-abandoned", 50, old)
	writeAt("unknown.txt", 60, old)

	// canCollect=false counts everything except replacing and deletes nothing.
	used, err := CollectNativeSRS(dir, replacing, now, map[string]bool{kept: true}, false)
	if err != nil {
		t.Fatalf("CollectNativeSRS(canCollect=false): %v", err)
	}
	if want := int64(10 + 20 + 30 + 50 + 60); used != want {
		t.Fatalf("used(canCollect=false) = %d; want %d", used, want)
	}

	// canCollect=true removes expired unreferenced blob and old .stage-* file, keeps unknown.txt, kept, fresh, and replacing.
	used, err = CollectNativeSRS(dir, replacing, now, map[string]bool{kept: true}, true)
	if err != nil {
		t.Fatalf("CollectNativeSRS(canCollect=true): %v", err)
	}
	if want := int64(10 + 30 + 60); used != want {
		t.Fatalf("used(canCollect=true) = %d; want %d", used, want)
	}
	for _, gone := range []string{expired + ".srs", ".stage-abandoned"} {
		if _, err := os.Stat(filepath.Join(dir, gone)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected %s to be deleted; stat err=%v", gone, err)
		}
	}
	for _, present := range []string{kept + ".srs", fresh + ".srs", replacing + ".srs", "unknown.txt"} {
		if _, err := os.Stat(filepath.Join(dir, present)); err != nil {
			t.Errorf("expected %s to remain; stat err=%v", present, err)
		}
	}
}
