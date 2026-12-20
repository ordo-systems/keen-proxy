package journal

import (
	"iter"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/ruletags"
)

var (
	reRuleSet = regexp.MustCompile(`(!\()?rule_set=(\[[^\]]*\]|[^\s)]+)`)
	reSource  = regexp.MustCompile(`source_ip_cidr=(\[[^\]]*\]|\S+)`)
)

func list(s string) []string {
	return strings.Fields(strings.Trim(s, "[]"))
}

// DescribeRule turns adapter.Rule.String() into a readable group, device,
// or network explanation. An empty rule means no rule matched.
func DescribeRule(cfg *model.Config, rule string) string {
	return DescribeRuleWithClientClasses(cfg, rule, nil)
}

// DescribeRuleWithClientClasses resolves compiled source-binding classes to their
// ordinary device policy before explaining the match.
func DescribeRuleWithClientClasses(cfg *model.Config, rule string, classBases map[string]string) string {
	if rule == "" {
		return "no rule matched — direct"
	}
	if strings.Contains(rule, "ip_is_private=true") {
		return "private address — always direct"
	}
	var who, what string
	var profile *model.NDMSProfile
	for _, m := range reRuleSet.FindAllStringSubmatch(rule, -1) {
		tags := list(m[2])
		invert := m[1] != ""
		if len(tags) == 0 {
			continue
		}
		t := tags[0]
		base, bound := classBases[t]
		if bound {
			t = base
		}
		switch {
		case t == ruletags.ClientOffTag:
			// Bound Full Direct shares the base Direct rule with OFF,
			// but only Full Direct can have a bound class.
			if bound {
				who = "device in full Direct mode"
			} else {
				who = "device excluded"
			}
		case strings.HasPrefix(t, ruletags.ClientFullTagPrefix):
			who = "device in full tunnel"
		case t == ruletags.ClientSplitTag:
			who = "device"
		case strings.HasPrefix(t, ruletags.ClientProfileTagPrefix):
			who = "device"
			index, err := strconv.Atoi(strings.TrimPrefix(t, ruletags.ClientProfileTagPrefix))
			if err == nil && cfg != nil && index >= 0 && index < len(cfg.NDMSProfiles) {
				profile = &cfg.NDMSProfiles[index]
			}
		case strings.HasPrefix(t, ruletags.GroupTagPrefix):
			what = groupByIndex(cfg, t)
		case strings.HasPrefix(t, ruletags.DNSTagPrefix):
			for g := range eligibleGroups(cfg, profile) {
				if ruletags.DomainTag(*g) == t {
					what = "DNS IP fallback: group «" + g.Name + "»"
					break
				}
			}
		case strings.HasPrefix(t, ruletags.NativeRuleSetTagPrefix):
			what = nativeSRSGroup(cfg, profile, tags)
		case strings.HasPrefix(t, ruletags.CountryTagPrefix), strings.HasPrefix(t, ruletags.CategoryTagPrefix):
			what = countryGroup(cfg, profile, tags, invert)
		}
	}
	if who == "" {
		if m := reSource.FindStringSubmatch(rule); m != nil {
			who = networkLabel(cfg, list(m[1]), what != "")
		}
	}
	if what != "" {
		if who != "" {
			return who + ": " + what
		}
		return what
	}
	if who == "device" {
		return "device: no group matched — direct"
	}
	if who != "" {
		return who
	}
	return rule
}

func groupByIndex(cfg *model.Config, tag string) string {
	i, err := strconv.Atoi(strings.TrimPrefix(tag, ruletags.GroupTagPrefix))
	if err != nil || cfg == nil || i < 0 || i >= len(cfg.Groups) {
		return "group " + tag
	}
	return "group «" + cfg.Groups[i].Name + "»"
}

// eligibleGroups yields active configured groups applicable to profile (or all
// active groups when profile is nil) in declaration order without copying Group.
func eligibleGroups(cfg *model.Config, profile *model.NDMSProfile) iter.Seq[*model.Group] {
	return func(yield func(*model.Group) bool) {
		if cfg == nil {
			return
		}
		for i := range cfg.Groups {
			g := &cfg.Groups[i]
			if g.Disabled || profile != nil && !g.MatchesNDMSProfile(*profile) {
				continue
			}
			if !yield(g) {
				return
			}
		}
	}
}

// Native assets are shared by content, so consider the complete tag list and
// the same profile that was eligible to choose the route.
func nativeSRSGroup(cfg *model.Config, profile *model.NDMSProfile, tags []string) string {
group:
	for g := range eligibleGroups(cfg, profile) {
		if g.IsGeo() || g.Target == model.TargetBlock {
			continue
		}
		n := 0
		for _, id := range g.NativeRuleSets {
			for _, source := range cfg.NativeRuleSets {
				if source.ID != id {
					continue
				}
				tag := ruletags.NativeRuleSetTagPrefix + source.Digest
				if slices.Contains(tags[:n], tag) {
					break
				}
				if n == len(tags) || tags[n] != tag {
					continue group
				}
				n++
				break
			}
		}
		if n == len(tags) {
			return "native SRS: group «" + g.Name + "»"
		}
	}
	return "native SRS rule set"
}

// countryGroup labels country and category tags and inversion, using a
// configured group name only for an exact match.
func countryGroup(cfg *model.Config, profile *model.NDMSProfile, tags []string, invert bool) string {
	var codes, cats []string
	for _, t := range tags {
		if c, ok := strings.CutPrefix(t, ruletags.CategoryTagPrefix); ok {
			cats = append(cats, strings.ToUpper(c))
		} else {
			codes = append(codes, strings.ToUpper(strings.TrimPrefix(t, ruletags.CountryTagPrefix)))
		}
	}
	all := strings.Join(append(append([]string{}, codes...), cats...), ", ")
	desc := "countries " + all
	switch {
	case invert:
		desc = "all except " + all
	case len(codes) == 0:
		desc = "categories " + all
	}
	for g := range eligibleGroups(cfg, profile) {
		if g.IsGeo() && g.Except == invert && sameSelectors(g.ActiveCountries(), codes) && sameSelectors(g.ActiveCategories(), cats) {
			return "group «" + g.Name + "» (" + desc + ")"
		}
	}
	return desc
}

func sameSelectors(active iter.Seq[string], expected []string) bool {
	i := 0
	for value := range active {
		if i == len(expected) || value != expected[i] {
			return false
		}
		i++
	}
	return i == len(expected)
}

// networkLabel identifies the network from rule source addresses. withGroup
// denotes a split-mode group rule; otherwise the network mode determines the label.
func networkLabel(cfg *model.Config, cidrs []string, withGroup bool) string {
	if cfg == nil {
		return "network " + strings.Join(cidrs, ", ")
	}
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			continue
		}
		for _, n := range cfg.Networks {
			np, err := netip.ParsePrefix(n.CIDR)
			if err != nil || np.Masked() != p.Masked() {
				continue
			}
			name := "network «" + n.Name + "»"
			switch {
			case withGroup:
				return name
			case n.Mode == model.ModeOff:
				return name + " excluded"
			case n.Mode == model.ModeFull:
				return name + " in full tunnel"
			default:
				return name + ": no group matched — direct"
			}
		}
	}
	return "network " + strings.Join(cidrs, ", ")
}
