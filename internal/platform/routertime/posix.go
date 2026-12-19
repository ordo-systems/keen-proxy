package routertime

import (
	"strings"
	"time"
)

const (
	secondsPerHour      = 3600
	defaultRuleHour     = 2
	maxRuleTimeHours    = 167
	maxTimezoneOffsetHr = 24
)

// posixMinutes evaluates a POSIX TZ string at now and returns signed minutes
// east of UTC plus normalized recurring DST rules when the string defines
// daylight saving. Unsupported or malformed strings fail closed.
func posixMinutes(spec string, now time.Time) (int, *DST, bool) {
	return posixMinutesMode(spec, now, false)
}

// posixFooterMinutes validates a TZif v2/v3 footer against the stricter syntax
// accepted by Go's TZif parser: no bare UTC/GMT and no compact hhmm extension.
func posixFooterMinutes(spec string, now time.Time) bool {
	_, _, ok := posixMinutesMode(spec, now, true)
	return ok
}

func posixMinutesMode(spec string, now time.Time, strictFooter bool) (int, *DST, bool) {
	spec = strings.TrimSpace(spec)
	if len(spec) == 0 || len(spec) > maxTZSpecLength || !printableASCII(spec) {
		return 0, nil, false
	}
	p := posixParser{spec: spec, strictFooter: strictFooter}
	stdName, ok := p.name()
	if !ok {
		return 0, nil, false
	}
	stdWest, present, ok := p.offset()
	if !ok {
		return 0, nil, false
	}
	if !present {
		// Bare UTC/GMT appears in configuration even though POSIX requires an
		// offset; both mean zero. TZif footers must use Go-compatible syntax.
		if !strictFooter && p.i == len(spec) && (stdName == "UTC" || stdName == "GMT") {
			return 0, nil, true
		}
		return 0, nil, false
	}
	stdEast := -stdWest
	stdMinutes, ok := eastMinutes(stdEast)
	if !ok {
		return 0, nil, false
	}
	if p.i == len(spec) {
		return stdMinutes, nil, true
	}
	if _, ok := p.name(); !ok {
		return 0, nil, false
	}
	dstEast := stdEast + secondsPerHour
	if p.i < len(spec) && spec[p.i] != ',' {
		dstWest, present, ok := p.offset()
		if !ok || !present {
			return 0, nil, false
		}
		dstEast = -dstWest
	}
	start, end := defaultUSRules[0], defaultUSRules[1]
	if p.i < len(spec) {
		if spec[p.i] != ',' {
			return 0, nil, false
		}
		p.i++
		start, ok = p.rule()
		if !ok || !p.literal(',') {
			return 0, nil, false
		}
		end, ok = p.rule()
		if !ok || p.i != len(spec) {
			return 0, nil, false
		}
	}
	dstMinutes, ok := eastMinutes(dstEast)
	if !ok {
		return 0, nil, false
	}
	dst := &DST{
		StandardMinutes: stdMinutes,
		DaylightMinutes: dstMinutes,
		Start:           start.normalized(),
		End:             end.normalized(),
	}
	if dstActive(now, start, end, stdEast, dstEast) {
		return dstMinutes, dst, true
	}
	return stdMinutes, dst, true
}

// dstActive finds the latest transition at or before now among adjacent years.
// Zero-based day 365 can normalize into the following year, so evaluating only
// the current calendar year misclassifies instants near a year boundary.
func dstActive(now time.Time, start, end posixRule, stdEast, dstEast int) bool {
	year := now.UTC().Add(time.Duration(stdEast) * time.Second).Year()
	var lastStart, lastEnd time.Time
	for y := year - 2; y <= year+1; y++ {
		if at := start.instant(y, stdEast); !at.After(now) && at.After(lastStart) {
			lastStart = at
		}
		if at := end.instant(y, dstEast); !at.After(now) && at.After(lastEnd) {
			lastEnd = at
		}
	}
	return lastStart.After(lastEnd)
}

// eastMinutes converts an east-of-UTC offset to the API's minute field. The
// frontend accepts integer offsets strictly inside +/-24 hours.
func eastMinutes(seconds int) (int, bool) {
	if seconds%60 != 0 {
		return 0, false
	}
	minutes := seconds / 60
	if minutes <= -maxTimezoneOffsetHr*60 || minutes >= maxTimezoneOffsetHr*60 {
		return 0, false
	}
	return minutes, true
}

type posixParser struct {
	spec         string
	i            int
	strictFooter bool
}

// name parses a POSIX timezone abbreviation: unquoted ASCII letters or a
// bracketed alphanumeric name such as <+10>. Abbreviations are bounded.
func (p *posixParser) name() (string, bool) {
	if p.i >= len(p.spec) {
		return "", false
	}
	if p.spec[p.i] == '<' {
		p.i++
		start := p.i
		for p.i < len(p.spec) && p.spec[p.i] != '>' {
			c := p.spec[p.i]
			if !isLetter(c) && !isDigit(c) && c != '+' && c != '-' {
				return "", false
			}
			p.i++
		}
		if p.i >= len(p.spec) || p.i-start < 3 || p.i-start > 16 {
			return "", false
		}
		name := p.spec[start:p.i]
		p.i++
		return name, true
	}
	start := p.i
	for p.i < len(p.spec) && isLetter(p.spec[p.i]) {
		p.i++
	}
	if p.i-start < 3 || p.i-start > 16 {
		p.i = start
		return "", false
	}
	return p.spec[start:p.i], true
}

// offset parses [+-]hh[:mm[:ss]], including a compact hhmm form used by some
// TZ strings. It returns seconds west of UTC, matching POSIX sign semantics.
func (p *posixParser) offset() (int, bool, bool) {
	start := p.i
	sign := 1
	if p.i < len(p.spec) && (p.spec[p.i] == '+' || p.spec[p.i] == '-') {
		if p.spec[p.i] == '-' {
			sign = -1
		}
		p.i++
	}
	if p.i >= len(p.spec) || !isDigit(p.spec[p.i]) {
		if p.i != start {
			return 0, false, false
		}
		return 0, false, true
	}
	digitsStart := p.i
	for p.i < len(p.spec) && isDigit(p.spec[p.i]) {
		p.i++
	}
	digits := p.i - digitsStart
	hours := 0
	for j := digitsStart; j < p.i; j++ {
		hours = hours*10 + int(p.spec[j]-'0')
	}
	minutes, seconds := 0, 0
	var ok bool
	switch {
	case digits == 4 && (p.i >= len(p.spec) || p.spec[p.i] != ':'):
		if p.strictFooter {
			return 0, false, false
		}
		hours = int(p.spec[digitsStart]-'0')*10 + int(p.spec[digitsStart+1]-'0')
		minutes = int(p.spec[digitsStart+2]-'0')*10 + int(p.spec[digitsStart+3]-'0')
		if minutes > 59 {
			return 0, false, false
		}
	case p.i < len(p.spec) && p.spec[p.i] == ':':
		if digits > 2 {
			return 0, false, false
		}
		p.i++
		minutes, ok = p.boundedNumber(1, 2)
		if !ok || minutes > 59 {
			return 0, false, false
		}
		if p.i < len(p.spec) && p.spec[p.i] == ':' {
			p.i++
			seconds, ok = p.boundedNumber(1, 2)
			if !ok || seconds > 59 {
				return 0, false, false
			}
		}
	case digits <= 2:
	default:
		return 0, false, false
	}
	if hours > maxTimezoneOffsetHr || (hours == maxTimezoneOffsetHr && (minutes != 0 || seconds != 0)) {
		return 0, false, false
	}
	return sign * (hours*secondsPerHour + minutes*60 + seconds), true, true
}

func (p *posixParser) boundedNumber(minDigits, maxDigits int) (int, bool) {
	start := p.i
	for p.i < len(p.spec) && isDigit(p.spec[p.i]) {
		if p.i-start >= maxDigits {
			return 0, false
		}
		p.i++
	}
	if p.i-start < minDigits {
		p.i = start
		return 0, false
	}
	value := 0
	for j := start; j < p.i; j++ {
		value = value*10 + int(p.spec[j]-'0')
	}
	return value, true
}

func (p *posixParser) literal(want byte) bool {
	if p.i < len(p.spec) && p.spec[p.i] == want {
		p.i++
		return true
	}
	return false
}

// rule parses a DST transition rule: Mm.w.d, Jn, or zero-based n, with an
// optional /time in wall-clock hours (default 02:00).
func (p *posixParser) rule() (posixRule, bool) {
	if p.i >= len(p.spec) {
		return posixRule{}, false
	}
	var rule posixRule
	switch p.spec[p.i] {
	case 'M':
		p.i++
		month, ok := p.boundedNumber(1, 2)
		if !ok || month < 1 || month > 12 || !p.literal('.') {
			return posixRule{}, false
		}
		week, ok := p.boundedNumber(1, 1)
		if !ok || week < 1 || week > 5 || !p.literal('.') {
			return posixRule{}, false
		}
		weekday, ok := p.boundedNumber(1, 1)
		if !ok || weekday > 6 {
			return posixRule{}, false
		}
		rule = posixRule{kind: 'M', month: month, week: week, weekday: weekday}
	case 'J':
		p.i++
		day, ok := p.boundedNumber(1, 3)
		if !ok || day < 1 || day > 365 {
			return posixRule{}, false
		}
		rule = posixRule{kind: 'J', day: day}
	default:
		day, ok := p.boundedNumber(1, 3)
		if !ok || day > 365 {
			return posixRule{}, false
		}
		rule = posixRule{kind: 'N', day: day}
	}
	rule.seconds = defaultRuleHour * secondsPerHour
	if p.literal('/') {
		seconds, ok := p.clock()
		if !ok {
			return posixRule{}, false
		}
		rule.seconds = seconds
	}
	return rule, true
}

func (p *posixParser) clock() (int, bool) {
	sign := 1
	if p.i < len(p.spec) && (p.spec[p.i] == '+' || p.spec[p.i] == '-') {
		if p.spec[p.i] == '-' {
			sign = -1
		}
		p.i++
	}
	hours, ok := p.boundedNumber(1, 3)
	if !ok || hours > maxRuleTimeHours {
		return 0, false
	}
	minutes, seconds := 0, 0
	if p.literal(':') {
		minutes, ok = p.boundedNumber(1, 2)
		if !ok || minutes > 59 {
			return 0, false
		}
		if p.literal(':') {
			seconds, ok = p.boundedNumber(1, 2)
			if !ok || seconds > 59 {
				return 0, false
			}
		}
	}
	return sign * (hours*secondsPerHour + minutes*60 + seconds), true
}

type posixRule struct {
	kind                 byte // 'M' month/week/weekday, 'J' Julian 1-based, 'N' zero-based
	month, week, weekday int
	day                  int
	seconds              int
}

// normalized exports the rule with every contract field present.
func (r posixRule) normalized() DSTRule {
	return DSTRule{
		Kind:    string([]byte{r.kind}),
		Day:     r.day,
		Month:   r.month,
		Week:    r.week,
		Weekday: r.weekday,
		Seconds: r.seconds,
	}
}

var defaultUSRules = [2]posixRule{
	{kind: 'M', month: 3, week: 2, weekday: 0, seconds: defaultRuleHour * secondsPerHour},
	{kind: 'M', month: 11, week: 1, weekday: 0, seconds: defaultRuleHour * secondsPerHour},
}

// instant converts a local wall-clock transition rule to a UTC instant for
// year. eastSeconds is the offset in force before the transition.
func (r posixRule) instant(year, eastSeconds int) time.Time {
	var day time.Time
	switch r.kind {
	case 'M':
		first := time.Date(year, time.Month(r.month), 1, 0, 0, 0, 0, time.UTC)
		dayOfMonth := 1 + (r.weekday-int(first.Weekday())+7)%7 + (r.week-1)*7
		last := time.Date(year, time.Month(r.month)+1, 0, 0, 0, 0, 0, time.UTC).Day()
		if dayOfMonth > last {
			dayOfMonth -= 7
		}
		day = time.Date(year, time.Month(r.month), dayOfMonth, 0, 0, 0, 0, time.UTC)
	case 'J':
		offset := r.day - 1
		if r.day >= 60 && isLeapYear(year) {
			offset++
		}
		day = time.Date(year, time.January, 1+offset, 0, 0, 0, 0, time.UTC)
	default:
		// Zero-based days are valid syntax from 0 through 365 in every year.
		// In a non-leap year day 365 normalizes through time.Date to January 1
		// of the following year rather than being rejected.
		day = time.Date(year, time.January, 1+r.day, 0, 0, 0, 0, time.UTC)
	}
	local := day.Add(time.Duration(r.seconds) * time.Second)
	return local.Add(-time.Duration(eastSeconds) * time.Second)
}

func isLeapYear(year int) bool {
	return year%4 == 0 && (year%100 != 0 || year%400 == 0)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isLetter(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}
