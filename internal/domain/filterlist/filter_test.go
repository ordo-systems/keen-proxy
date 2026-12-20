package filterlist

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestFormatsAndLastGood(t *testing.T) {
	p, err := Parse(strings.NewReader("# test\n0.0.0.0 ads.test tracker.test\n||bad.test^\n@@||safe.bad.test^\nsite.test/path\n"))
	require.NoError(t, err)
	require.Len(t, p.Domains, 3)
	require.Len(t, p.Allow, 1)
	require.Equal(t, 1, p.Skipped)
	bad := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if bad {
			w.Write([]byte("OK\n"))
			return
		}
		w.Write([]byte("ads.test\nbad.test\n@@||safe.bad.test^\n"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	m := New(dir, srv.Client())
	cfg := model.Filters{Sources: []model.FilterSource{{ID: "test", URL: srv.URL, Enabled: true}}, Exceptions: []string{"except.bad.test"}}
	m.Configure(cfg)
	require.NoError(t, m.Refresh(context.Background(), false))
	require.NotEmpty(t, m.Match("sub.ads.test."), "match/exception")
	require.Empty(t, m.Match("safe.bad.test"), "match/exception")
	require.Empty(t, m.Match("except.bad.test"), "match/exception")
	bad = true
	require.Error(t, m.Refresh(context.Background(), false), "bad update accepted")
	require.NotEmpty(t, m.Match("ads.test"), "last good lost")
	restart := New(dir, srv.Client())
	restart.Configure(cfg)
	require.NotEmpty(t, restart.Match("ads.test"), "snapshot lost at restart")
	cfg.Sources[0].Enabled = false
	m.Configure(cfg)
	require.Empty(t, m.Match("ads.test"), "disabled list active")
}

func TestCosmeticRuleDoesNotBlockWholeSite(t *testing.T) {
	p, err := Parse(strings.NewReader("ads.test\nexample.org##.sponsor\nexample.net#@#.ad\n"))
	require.NoError(t, err)
	require.Len(t, p.Domains, 1)
	require.Equal(t, 2, p.Skipped)
}

// TestParseFieldBoundariesAndReuse pins the 8-field scratch limit, 9-field
// fallback, mixed whitespace, malformed-prefix skip, and next-line reuse.
func TestParseFieldBoundariesAndReuse(t *testing.T) {
	input := "0.0.0.0\td1.test\u00a0d2.test\u2003d3.test d4.test d5.test d6.test d7.test\n" +
		"127.0.0.1 e1.test e2.test e3.test e4.test e5.test e6.test e7.test e8.test\n" +
		"bad-prefix skip.test\n" +
		"tail.test\n"
	p, err := Parse(strings.NewReader(input))
	require.NoError(t, err)
	const want = "d1.test d2.test d3.test d4.test d5.test d6.test d7.test " +
		"e1.test e2.test e3.test e4.test e5.test e6.test e7.test e8.test tail.test"
	require.Equal(t, want, strings.Join(p.Domains, " "), "domains")
	require.Empty(t, p.Allow, "allow")
	require.Equal(t, 1, p.Skipped, "skipped")
}

func TestParseInlineComments(t *testing.T) {
	input := "ads.test # space comment\ntracker.test\t# tab comment\n@@||safe.test^ # allow comment\n"
	p, err := Parse(strings.NewReader(input))
	require.NoError(t, err)
	require.Equal(t, "ads.test tracker.test", strings.Join(p.Domains, " "), "Parse() = %#v", p)
	require.Equal(t, "safe.test", strings.Join(p.Allow, " "), "Parse() = %#v", p)
	require.Zero(t, p.Skipped, "Parse() = %#v", p)
}

func TestParseMarkerSemantics(t *testing.T) {
	for _, tc := range []struct {
		name, input, domains, allow string
		skipped                     int
	}{
		{
			"canonical markers",
			"ok.test\n" +
				"@@||safe.test^\n" +
				"block.test ##\n" +
				"block.test #@#\n" +
				"block.test #?#\n" +
				"block.test #$#\n" +
				"@@||allow.bad.test^ ##\n" +
				"@@||allow.bad.test^ #@#\n" +
				"@@||allow.bad.test^ #?#\n" +
				"@@||allow.bad.test^ #$#\n",
			"ok.test", "safe.test", 8,
		},
		{"late marker after inline-looking hash", "ok.test\nlate.test # comment ##\n", "ok.test", "", 1},
		{
			"late marker after prior bad hash",
			"ok.test\n" +
				"0.0.0.0 good.test bad#x # comment #@#\n",
			"ok.test", "", 1,
		},
		{"leading ignores do not skip", "ok.test\n#lead ##\n!lead #@#\n[lead #?#]\n", "ok.test", "", 0},
		{"separated and split markers", "ok.test\nseparated.test #?# .ad\nsplit.test #? #\n", "ok.test split.test", "", 1},
		{"nbsp is not inline whitespace", "ok.test\nascii.test # note\ntab.test\t# note\nunicode.test\u00a0# note\n", "ascii.test ok.test tab.test", "", 1},
		{"first hash only on hosts line", "ok.test\n0.0.0.0 host.test bad#x # trailing.test\n", "host.test ok.test trailing.test", "", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Parse(strings.NewReader(tc.input))
			require.NoError(t, err)
			require.Equal(t, tc.domains, strings.Join(p.Domains, " "), "domains")
			require.Equal(t, tc.allow, strings.Join(p.Allow, " "), "allow")
			require.Equal(t, tc.skipped, p.Skipped, "skipped")
		})
	}
}

func TestParseRuleLimit(t *testing.T) {
	block := strings.Repeat("a.test\n", MaxRules-2)
	allow := strings.Repeat("@@||allow.test^\n", 2)
	atLimit := block + allow
	p, err := Parse(strings.NewReader(atLimit))
	require.NoError(t, err)
	require.Equal(t, []string{"a.test"}, p.Domains, "at MaxRules domains")
	require.Equal(t, []string{"allow.test"}, p.Allow, "at MaxRules allow")
	require.Zero(t, p.Skipped, "at MaxRules skipped")
	p, err = Parse(io.MultiReader(strings.NewReader(atLimit), strings.NewReader("a.test\n")))
	require.EqualError(t, err, "at most 200000 rules", "over MaxRules error")
	require.Empty(t, p.Domains, "over MaxRules returned partial domains")
	require.Empty(t, p.Allow, "over MaxRules returned partial allow")
	require.Zero(t, p.Skipped, "over MaxRules returned partial skipped")
}

func TestParseByteLimit(t *testing.T) {
	chunk := "#" + strings.Repeat("x", 4094) + "\n"
	stream := func(n int64) io.Reader {
		readers := make([]io.Reader, 0, MaxBytes/len(chunk)+2)
		readers = append(readers, strings.NewReader("ads.test\n"))
		for i := 0; i < MaxBytes+1; i += len(chunk) {
			readers = append(readers, strings.NewReader(chunk))
		}
		return io.LimitReader(io.MultiReader(readers...), n)
	}
	p, err := Parse(stream(MaxBytes))
	require.NoError(t, err)
	require.Equal(t, []string{"ads.test"}, p.Domains, "at MaxBytes domains")
	require.Empty(t, p.Allow, "at MaxBytes allow")
	require.Zero(t, p.Skipped, "at MaxBytes skipped")
	p, err = Parse(stream(MaxBytes + 1))
	require.EqualError(t, err, "list exceeds 8 MiB", "over MaxBytes error")
	require.Empty(t, p.Domains, "over MaxBytes returned partial domains")
	require.Empty(t, p.Allow, "over MaxBytes returned partial allow")
	require.Zero(t, p.Skipped, "over MaxBytes returned partial skipped")
}

func TestParseLateReadError(t *testing.T) {
	readErr := errors.New("late read failure")
	input := "ads.test\nbad-prefix skip.test\n@@||allowed.test^\n"
	p, err := Parse(io.MultiReader(strings.NewReader(input), iotest.ErrReader(readErr)))
	require.ErrorIs(t, err, readErr)
	require.Empty(t, p.Domains, "returned partial result: %#v", p)
	require.Empty(t, p.Allow, "returned partial result: %#v", p)
	require.Zero(t, p.Skipped, "returned partial result: %#v", p)
}
