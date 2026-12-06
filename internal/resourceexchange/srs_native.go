package resourceexchange

import (
	"bytes"
	"errors"
	"fmt"
	"regexp/syntax"
	"unicode"
	"unicode/utf8"

	"github.com/sagernet/sing-box/common/srs"
)

// MaxNativeSRSBytes bounds the on-disk and upload size of a native rule set.
const MaxNativeSRSBytes = 1 << 20

const (
	maxNativeSRSBodyBytes    = 2 << 20
	maxNativeSRSRules        = 1024
	maxNativeSRSDepth        = 8
	maxNativeSRSKeywords     = 512
	maxNativeSRSRegexes      = 128
	maxNativeSRSRegexBytes   = 512
	maxNativeSRSRegexProgram = 2048
	maxNativeSRSRegexTotal   = 8192
)

// ValidateNativeSRS accepts only the bounded destination predicates supported by
// native routing. It validates the original bytes without recovering editable entries.
func ValidateNativeSRS(data []byte) error {
	if len(data) > MaxNativeSRSBytes {
		return fmt.Errorf("SRS file exceeds %d bytes", MaxNativeSRSBytes)
	}
	if issue := preflightSRS(data, true); issue != nil {
		return fmt.Errorf("%s: %s", issue.location, issue.message)
	}
	// Use the engine's raw matcher path only after the wire guard has checked
	// every length, predicate and recursion bound.
	if _, err := srs.Read(bytes.NewReader(data), false); err != nil {
		return fmt.Errorf("cannot read native SRS rules: %w", err)
	}
	return nil
}

func (g *srsGuard) readLogicalRule(location string, depth int) *ruleSetInputError {
	if depth >= maxNativeSRSDepth {
		return invalidRuleSet(location, "SRS logical rule nested too deep")
	}
	mode, ok := g.readByte() // 0 = AND, 1 = OR
	if !ok || mode > 1 {
		return invalidRuleSet(location+".mode", "invalid SRS logical rule mode")
	}
	if issue := g.readRules(location+".rules", depth+1); issue != nil {
		return issue
	}
	return g.readInvert(location)
}

func (g *srsGuard) checkNativeStrings(item byte) error {
	used, maxCount, maxLen := &g.keywords, maxNativeSRSKeywords, maxSuffixBytes
	if item == srsRegexItem {
		used, maxCount, maxLen = &g.regexes, maxNativeSRSRegexes, maxNativeSRSRegexBytes
	}
	count, ok := g.readCount(maxCount - *used)
	if !ok || count == 0 {
		return errors.New("invalid or excessive SRS string count")
	}
	*used += count
	for range count {
		size, ok := g.readCount(maxLen)
		if !ok || size == 0 {
			return errors.New("invalid or excessive SRS string length")
		}
		value, ok := g.take(size)
		if !ok || !utf8.Valid(value) || bytes.IndexFunc(value, unicode.IsControl) >= 0 {
			return errors.New("invalid SRS string value")
		}
		if item != srsRegexItem {
			continue
		}
		// These are the same syntax flags as the engine's regexp.Compile.
		// Bound the program before simplifying, which expands counted repeats.
		expression, err := syntax.Parse(string(value), syntax.Perl)
		if err != nil {
			return errors.New("invalid SRS regular expression")
		}
		cost := 2 + nativeSRSRegexCost(expression) // fail and match instructions
		if cost > maxNativeSRSRegexProgram {
			return errors.New("SRS regular expression program limit exceeded")
		}
		g.regexCost += cost
		if g.regexCost > maxNativeSRSRegexTotal {
			return errors.New("SRS total regular expression program limit exceeded")
		}
	}
	return nil
}

// Count an upper bound on instructions and rune table entries without expanding
// repeats. Two slots cover capture/quantifier overhead; one per child covers
// alternation and counted optional copies. Charge character class runes too.
func nativeSRSRegexCost(expression *syntax.Regexp) int {
	cost := 2 + len(expression.Rune)
	for _, child := range expression.Sub {
		cost += 1 + nativeSRSRegexCost(child)
		if cost > maxNativeSRSRegexProgram {
			return maxNativeSRSRegexProgram + 1
		}
	}
	if expression.Op == syntax.OpRepeat {
		// Unbounded {n,} uses n copies and loops on the last one.
		cost *= max(1, expression.Min, expression.Max)
	}
	return min(cost, maxNativeSRSRegexProgram+1)
}
