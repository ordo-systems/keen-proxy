package resourceexchange

import (
	"bytes"
	"encoding/binary"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/option"
)

func TestValidateNativeSRSFixtures(t *testing.T) {
	for _, fixture := range []struct {
		name       string
		nativeOnly bool
	}{
		{"geosite-agilebits.srs", false},
		{"geosite-category-ai-chat-!cn.srs", true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			data, err := os.ReadFile("testdata/" + fixture.name)
			if err != nil {
				t.Fatal(err)
			}
			if count, err := ValidateNativeSRS(data); err != nil || count == 0 {
				t.Fatalf("native rule count = %d, err = %v", count, err)
			}
			if fixture.nativeOnly {
				if editable := Decode(SRS, data); editable.Valid || len(editable.List.Entries) != 0 {
					t.Fatalf("editable import must still reject non-convertible predicates: %+v", editable)
				}
			}
		})
	}
}

func TestValidateNativeSRSLogicalPredicates(t *testing.T) {
	rules := []option.HeadlessRule{{Type: "logical", LogicalOptions: option.LogicalHeadlessRule{
		Mode: "and",
		Rules: []option.HeadlessRule{
			{Type: "default", DefaultOptions: option.DefaultHeadlessRule{
				Domain:       []string{"only.example.org"},
				DomainSuffix: []string{"example.net", ".subdomains.example.org"},
			}},
			{Type: "logical", LogicalOptions: option.LogicalHeadlessRule{
				Mode:   "or",
				Invert: true,
				Rules: []option.HeadlessRule{
					{Type: "default", DefaultOptions: option.DefaultHeadlessRule{
						DomainKeyword: []string{"chat"},
						DomainRegex:   []string{`^chat-\d{1,3}\.example\.net$`},
						Invert:        true,
					}},
					{Type: "default", DefaultOptions: option.DefaultHeadlessRule{
						IPCIDR: []string{"192.0.2.0/24", "2001:db8::/32"},
					}},
				},
			}},
		},
	}}}
	if count, err := ValidateNativeSRS(writeNativeSRSTestRules(t, rules...)); err != nil || count != 5 {
		t.Fatalf("native rule count = %d, err = %v; want 5 rule nodes", count, err)
	}
}

func TestValidateNativeSRSRejectsMalformedAndUnsupported(t *testing.T) {
	addr := []byte{192, 0, 2, 1}
	body := srsTestRule(6, srsTestRange(addr, addr), 0)
	valid := packSRSTestBody(t, 2, body)
	oversized := make([]byte, MaxNativeSRSBytes+1)
	copy(oversized, valid)
	badChecksum := bytes.Clone(valid)
	badChecksum[len(badChecksum)-1] ^= 1
	unsupported := writeNativeSRSTestRules(t, option.HeadlessRule{Type: "logical", LogicalOptions: option.LogicalHeadlessRule{
		Mode: "or",
		Rules: []option.HeadlessRule{{Type: "default", DefaultOptions: option.DefaultHeadlessRule{
			Domain:     []string{"example.org"},
			SourcePort: []uint16{12345},
		}}},
	}})

	for _, tc := range []struct {
		name, reason string
		data         []byte
	}{
		{"empty file", "invalid SRS header", nil},
		{"unsupported version", "supported rule-set versions", packSRSTestBody(t, 6, body)},
		{"too large raw", "file exceeds", oversized},
		{"too large inflated", "decompression limit", packSRSTestBody(t, 2, make([]byte, maxNativeSRSBodyBytes+1))},
		{"invalid checksum", "invalid zlib stream", badChecksum},
		{"truncated stream", "invalid zlib stream", valid[:len(valid)-1]},
		{"concatenated streams", "trailing compressed data", append(bytes.Clone(valid), valid[4:]...)},
		{"trailing inflated bytes", "unexpected data after", packSRSTestBody(t, 2, append(bytes.Clone(body), 0))},
		{"empty set", "invalid or excessive SRS rule count", packSRSTestBody(t, 2, []byte{0})},
		{"empty default", "at least one predicate", packSRSTestBody(t, 2, []byte{1, 0, 0xff, 1})},
		{"empty logical", "invalid or excessive SRS rule count", packSRSTestBody(t, 2, []byte{1, 1, 0, 0, 1})},
		{"unknown rule type", "unsupported SRS rule type", packSRSTestBody(t, 2, []byte{1, 2})},
		{"invalid logical mode", "logical rule mode", packSRSTestBody(t, 2, []byte{1, 1, 2})},
		{"invalid logical inversion", "invalid SRS inversion flag", packSRSTestBody(t, 2, append(append([]byte{1, 1, 1, 1}, body[1:]...), 2))},
		{"invalid default inversion", "invalid SRS inversion flag", packSRSTestBody(t, 2, append(bytes.Clone(body[:len(body)-1]), 2))},
		{"unsupported nested predicate", ".source_port: unsupported SRS rule item", unsupported},
		{"unknown predicate", "unsupported SRS rule item", packSRSTestBody(t, 2, []byte{1, 0, 0xfe})},
		{"malformed trie", "invalid SRS domain trie", packSRSTestBody(t, 2, srsTestRule(2, srsTestTrie(3, 0b110, []byte("a")), 0))},
		{"control trie label", "invalid SRS domain trie label", packSRSTestBody(t, 2, srsTestRule(2, srsTestTrie(2, 0b110, []byte{0}), 0))},
		{"malformed IP range", "invalid or unordered SRS IP range", packSRSTestBody(t, 2, srsTestRule(6, srsTestRange([]byte{192, 0, 2, 2}, addr), 0))},
		{"IP prefix expansion limit", "too many prefixes", packSRSTestBody(t, 2, srsTestRule(6, srsTestExpandingRanges(), 0))},
		{"duplicate keyword item", "duplicate SRS domain_keyword", packSRSTestBody(t, 2, []byte{1, 0, 3, 1, 1, 'a', 3, 1, 1, 'b', 0xff, 0})},
		{"empty keyword list", "string count", packSRSTestBody(t, 2, srsTestRule(3, []byte{0}, 0))},
		{"truncated string", "string value", packSRSTestBody(t, 2, []byte{1, 0, 3, 1, 1})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateNativeSRS(tc.data); err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("expected %q rejection, got %v", tc.reason, err)
			}
		})
	}
}

func TestValidateNativeSRSRuleTreeLimits(t *testing.T) {
	addr := []byte{192, 0, 2, 1}
	leaf := srsTestRule(6, srsTestRange(addr, addr), 0)[1:]
	// Each declared array is within budget on its own; its nodes must also
	// count against the budget shared with the rest of the rule tree.
	many := binary.AppendUvarint([]byte{2, 1, 1}, maxNativeSRSRules-1)
	many = append(many, bytes.Repeat(leaf, maxNativeSRSRules-1)...)
	many = append(append(many, 0), leaf...)
	deep := append([]byte{1}, bytes.Repeat([]byte{1, 0, 1}, maxNativeSRSDepth+1)...)
	deep = append(deep, leaf...)
	deep = append(deep, make([]byte, maxNativeSRSDepth+1)...)
	for _, tc := range []struct {
		name, reason string
		body         []byte
	}{
		{"too many total nodes", "SRS rule count", many},
		{"too deep", "logical rule nested too deep", deep},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateNativeSRS(packSRSTestBody(t, 2, tc.body)); err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("expected %q rejection, got %v", tc.reason, err)
			}
		})
	}
}

func TestValidateNativeSRSStringAndRegexLimits(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		fields       option.DefaultHeadlessRule
	}{
		{"empty keyword", "string length", option.DefaultHeadlessRule{DomainKeyword: []string{""}}},
		{"invalid UTF-8", "string value", option.DefaultHeadlessRule{DomainKeyword: []string{"\xff"}}},
		{"control character", "string value", option.DefaultHeadlessRule{DomainKeyword: []string{"foo\nbar"}}},
		{"too many keywords", "string count", option.DefaultHeadlessRule{DomainKeyword: slices.Repeat([]string{"chat"}, maxNativeSRSKeywords+1)}},
		{"regex syntax", "invalid SRS regular expression", option.DefaultHeadlessRule{DomainRegex: []string{"["}}},
		{"too long regex", "string length", option.DefaultHeadlessRule{DomainRegex: []string{strings.Repeat("a", maxNativeSRSRegexBytes+1)}}},
		{"too many regexes", "string count", option.DefaultHeadlessRule{DomainRegex: slices.Repeat([]string{"x"}, maxNativeSRSRegexes+1)}},
		{"counted regex expansion", "regular expression program limit", option.DefaultHeadlessRule{DomainRegex: []string{`^(?:(?:abcdefghij){100}){10}$`}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := writeNativeSRSTestRules(t, option.HeadlessRule{Type: "default", DefaultOptions: tc.fields})
			if _, err := ValidateNativeSRS(data); err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("expected %q rejection, got %v", tc.reason, err)
			}
		})
	}
}

func TestValidateNativeSRSRegexBudgetAcrossRules(t *testing.T) {
	rules := slices.Repeat([]option.HeadlessRule{{Type: "default", DefaultOptions: option.DefaultHeadlessRule{
		DomainRegex: []string{`(?:abcdefghijklmnopqrstuvwxyz){64}`},
	}}}, 5)
	if _, err := ValidateNativeSRS(writeNativeSRSTestRules(t, rules[:4]...)); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateNativeSRS(writeNativeSRSTestRules(t, rules...)); err == nil || !strings.Contains(err.Error(), "total regular expression program limit") {
		t.Fatalf("expected aggregate program rejection, got %v", err)
	}
}

func writeNativeSRSTestRules(t *testing.T, rules ...option.HeadlessRule) []byte {
	t.Helper()
	var data bytes.Buffer
	if err := srs.Write(&data, option.PlainRuleSet{Rules: rules}, 2); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}
