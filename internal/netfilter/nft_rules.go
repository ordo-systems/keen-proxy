package netfilter

import (
	"fmt"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
)

type nftExpr = map[string]any

func nftRulesMatch(want []string, got [][]nftExpr) (bool, error) {
	if len(want) != len(got) {
		return false, nil
	}
	for i, rule := range want {
		expr, err := nftRuleJSON(rule)
		if err != nil {
			return false, err
		}
		nftNormalizeL4Proto(got[i])
		if !reflect.DeepEqual(got[i], expr) {
			return false, nil
		}
	}
	return true, nil
}

// Protocol values may be symbolic or numeric in nft JSON. Normalize only the
// two protocols used by the renderer; unknown expressions still fail matching.
func nftNormalizeL4Proto(rule []nftExpr) {
	proto := func(v any) any {
		switch v {
		case float64(6):
			return "tcp"
		case float64(17):
			return "udp"
		default:
			return v
		}
	}
	for _, expr := range rule {
		match, _ := expr["match"].(nftExpr)
		left, _ := match["left"].(nftExpr)
		meta, _ := left["meta"].(nftExpr)
		if meta["key"] != "l4proto" {
			continue
		}
		if set, ok := match["right"].(nftExpr); ok {
			if values, ok := set["set"].([]any); ok {
				for i, v := range values {
					values[i] = proto(v)
				}
			}
		} else {
			match["right"] = proto(match["right"])
		}
	}
}

// nftRuleJSON projects only the fixed clauses emitted by nftChains into nft's
// live JSON representation. It deliberately does not parse arbitrary nft rules.
func nftRuleJSON(rule string) ([]nftExpr, error) {
	var out []nftExpr
	for words := strings.Fields(rule); len(words) != 0; {
		predicate, consumed, err := nftPredicateJSON(words)
		if err != nil {
			return nil, err
		}
		if consumed == 0 {
			return nftActionJSON(out, words)
		}
		out = append(out, predicate)
		words = words[consumed:]
	}
	return out, nil
}

// nftPredicateJSON consumes one match expression. Zero consumption means the
// remaining words must form a terminal action.
func nftPredicateJSON(words []string) (nftExpr, int, error) {
	if len(words) >= 2 && words[0] == "iifname" {
		iface, err := strconv.Unquote(words[1])
		if err != nil {
			return nil, 0, fmt.Errorf("invalid rendered nft interface: %w", err)
		}
		return nftMatch("==", nftKey("meta", "iifname"), iface), 2, nil
	}
	if len(words) < 3 {
		return nil, 0, nil
	}
	return nftFieldPredicateJSON(words)
}

// Field predicates start with a two-word key. Longer keys are disjoint from
// these and need a fourth word before they can consume anything.
func nftFieldPredicateJSON(words []string) (nftExpr, int, error) {
	switch [2]string{words[0], words[1]} {
	case [2]string{"meta", "l4proto"}:
		left := nftKey("meta", "l4proto")
		if len(words) >= 6 && strings.Join(words[:6], " ") == nftDNSProto {
			return nftMatch("==", left, nftExpr{"set": []any{"tcp", "udp"}}), 6, nil
		}
		return nftMatch("==", left, words[2]), 3, nil
	case [2]string{"ip", "saddr"}, [2]string{"ip", "daddr"}:
		return nftMatch("==", nftPayload("ip", words[1]), nftAddressJSON(words[2])), 3, nil
	case [2]string{"tcp", "dport"}, [2]string{"udp", "dport"}, [2]string{"th", "dport"}:
		return nftDestinationPortPredicateJSON(words)
	case [2]string{"ct", "direction"}:
		return nftMatch("==", nftKey("ct", "direction"), words[2]), 3, nil
	case [2]string{"ct", "status"}:
		return nftMatch("in", nftKey("ct", "status"), words[2]), 3, nil
	}
	return nftQualifiedPredicateJSON(words)
}

// Only the renderer's two-port set is recognized; other values are scalar.
func nftDestinationPortPredicateJSON(words []string) (nftExpr, int, error) {
	left := nftPayload(words[0], "dport")
	if len(words) >= 6 && words[2] == "{" && words[5] == "}" {
		ports := []any{nftPort(strings.TrimSuffix(words[3], ",")), nftPort(words[4])}
		return nftMatch("==", left, nftExpr{"set": ports}), 6, nil
	}
	return nftMatch("==", left, nftPort(words[2])), 3, nil
}

// The conntrack tuple and FIB lookup use a three-word key before the value.
func nftQualifiedPredicateJSON(words []string) (nftExpr, int, error) {
	if len(words) >= 4 {
		switch [3]string{words[0], words[1], words[2]} {
		case [3]string{"ct", "original", "proto-dst"}:
			return nftMatch("==", nftExpr{"ct": nftExpr{"key": "proto-dst", "dir": "original"}}, nftPort(words[3])), 4, nil
		case [3]string{"fib", "daddr", "type"}:
			return nftMatch("==", nftExpr{"fib": nftExpr{"result": "type", "flags": []any{"daddr"}}}, words[3]), 4, nil
		}
	}
	return nil, 0, nil
}

// nftActionJSON requires an action to consume the entire remainder of the rule.
func nftActionJSON(out []nftExpr, words []string) ([]nftExpr, error) {
	switch words[0] {
	case "redirect":
		if action := nftRedirectActionJSON(words); action != nil {
			return append(out, action), nil
		}
	case "tproxy":
		if nftMarkedTProxyAction(words) {
			return nftTProxyJSON(out, words[2], words[9])
		}
	case "return":
		if len(words) == 1 {
			return append(out, nftExpr{"return": nil}), nil
		}
	case "reject":
		if strings.Join(words, " ") == nftReject {
			return append(out, nftExpr{"reject": nftExpr{"type": "icmp", "expr": "port-unreachable"}}), nil
		}
	}
	return nil, fmt.Errorf("%w: unsupported rendered rule clause %q", errNFTUnsupportedOutput, words[0])
}

// A matched redirect keeps the written port order and nftPort's numeric fallback.
func nftRedirectActionJSON(words []string) nftExpr {
	if len(words) != 3 || words[1] != "to" {
		return nil
	}
	port, ok := strings.CutPrefix(words[2], ":")
	if !ok {
		return nil
	}
	first, last, ranged := strings.Cut(port, "-")
	var target any = nftPort(first)
	if ranged {
		target = nftExpr{"range": []any{target, nftPort(last)}}
	}
	return nftExpr{"redirect": nftExpr{"port": target}}
}

// Check the fixed TPROXY grammar before parsing the variable endpoint and mark.
func nftMarkedTProxyAction(words []string) bool {
	return len(words) == 11 && words[1] == "to" &&
		strings.Join(words[3:9], " ") == "meta mark set meta mark |" && words[10] == "accept"
}

// TPROXY is always followed by the mark update and accept in the same rule.
func nftTProxyJSON(out []nftExpr, endpoint, markText string) ([]nftExpr, error) {
	addr, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return nil, fmt.Errorf("invalid rendered nft tproxy endpoint: %w", err)
	}
	mark, err := strconv.ParseUint(markText, 0, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid rendered nft tproxy mark: %w", err)
	}
	return append(out,
		nftExpr{"tproxy": nftExpr{"addr": addr.Addr().String(), "port": float64(addr.Port())}},
		nftExpr{"mangle": nftExpr{"key": nftKey("meta", "mark"), "value": nftExpr{"|": []any{nftKey("meta", "mark"), float64(mark)}}}},
		nftExpr{"accept": nil},
	), nil
}

func nftAddressJSON(text string) any {
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		return text
	}
	addr := prefix.Addr().String()
	if prefix.Bits() == 32 {
		return addr
	}
	return nftExpr{"prefix": nftExpr{"addr": addr, "len": float64(prefix.Bits())}}
}

func nftPort(text string) float64 {
	value, _ := strconv.ParseUint(text, 10, 16)
	return float64(value)
}

func nftKey(kind, name string) nftExpr {
	return nftExpr{kind: nftExpr{"key": name}}
}

func nftPayload(protocol, field string) nftExpr {
	return nftExpr{"payload": nftExpr{"protocol": protocol, "field": field}}
}

func nftMatch(op string, left nftExpr, right any) nftExpr {
	return nftExpr{"match": nftExpr{"op": op, "left": left, "right": right}}
}
