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
	add := func(kind string, value any) { out = append(out, nftExpr{kind: value}) }
	key := func(kind, name string) nftExpr { return nftExpr{kind: nftExpr{"key": name}} }
	match := func(op string, left nftExpr, right any) {
		add("match", nftExpr{"op": op, "left": left, "right": right})
	}
	port := func(n string) float64 {
		value, _ := strconv.ParseUint(n, 10, 16)
		return float64(value)
	}
	words := strings.Fields(rule)
	take := func(n int) { words = words[n:] }
	for len(words) != 0 {
		switch {
		case words[0] == "iifname" && len(words) >= 2:
			iface, err := strconv.Unquote(words[1])
			if err != nil {
				return nil, fmt.Errorf("invalid rendered nft interface: %w", err)
			}
			match("==", key("meta", "iifname"), iface)
			take(2)
		case len(words) >= 6 && strings.Join(words[:6], " ") == nftDNSProto:
			match("==", key("meta", "l4proto"), nftExpr{"set": []any{"tcp", "udp"}})
			take(6)
		case len(words) >= 3 && words[0] == "meta" && words[1] == "l4proto":
			match("==", key("meta", "l4proto"), words[2])
			take(3)
		case len(words) >= 3 && words[0] == "ip" && (words[1] == "saddr" || words[1] == "daddr"):
			var address any = words[2]
			if prefix, err := netip.ParsePrefix(words[2]); err == nil {
				address = prefix.Addr().String()
				if prefix.Bits() != 32 {
					address = nftExpr{"prefix": nftExpr{"addr": address, "len": float64(prefix.Bits())}}
				}
			}
			match("==", nftExpr{"payload": nftExpr{"protocol": "ip", "field": words[1]}}, address)
			take(3)
		case len(words) >= 3 && words[1] == "dport" && (words[0] == "tcp" || words[0] == "udp" || words[0] == "th"):
			var value any = port(words[2])
			n := 3
			if len(words) >= 6 && words[2] == "{" && words[5] == "}" {
				n = 6
				value = nftExpr{"set": []any{port(strings.TrimSuffix(words[3], ",")), port(words[4])}}
			}
			match("==", nftExpr{"payload": nftExpr{"protocol": words[0], "field": "dport"}}, value)
			take(n)
		case len(words) >= 4 && words[0] == "ct" && words[1] == "original" && words[2] == "proto-dst":
			match("==", nftExpr{"ct": nftExpr{"key": "proto-dst", "dir": "original"}}, port(words[3]))
			take(4)
		case len(words) >= 3 && words[0] == "ct" && words[1] == "direction":
			match("==", key("ct", "direction"), words[2])
			take(3)
		case len(words) >= 3 && words[0] == "ct" && words[1] == "status":
			match("in", key("ct", "status"), words[2])
			take(3)
		case len(words) >= 4 && words[0] == "fib" && words[1] == "daddr" && words[2] == "type":
			match("==", nftExpr{"fib": nftExpr{"result": "type", "flags": []any{"daddr"}}}, words[3])
			take(4)
		case len(words) == 3 && words[0] == "redirect" && words[1] == "to" && strings.HasPrefix(words[2], ":"):
			first, last, ranged := strings.Cut(words[2][1:], "-")
			var target any = port(first)
			if ranged {
				target = nftExpr{"range": []any{target, port(last)}}
			}
			add("redirect", nftExpr{"port": target})
			take(3)
		case len(words) == 11 && words[0] == "tproxy" && words[1] == "to" &&
			strings.Join(words[3:9], " ") == "meta mark set meta mark |" && words[10] == "accept":
			addr, err := netip.ParseAddrPort(words[2])
			if err != nil {
				return nil, fmt.Errorf("invalid rendered nft tproxy endpoint: %w", err)
			}
			mark, err := strconv.ParseUint(words[9], 0, 32)
			if err != nil {
				return nil, fmt.Errorf("invalid rendered nft tproxy mark: %w", err)
			}
			add("tproxy", nftExpr{"addr": addr.Addr().String(), "port": float64(addr.Port())})
			add("mangle", nftExpr{"key": key("meta", "mark"), "value": nftExpr{"|": []any{key("meta", "mark"), float64(mark)}}})
			add("accept", nil)
			take(11)
		case len(words) == 1 && words[0] == "return":
			add("return", nil)
			take(1)
		case strings.Join(words, " ") == nftReject:
			add("reject", nftExpr{"type": "icmp", "expr": "port-unreachable"})
			take(len(words))
		default:
			return nil, fmt.Errorf("%w: unsupported rendered rule clause %q", errNFTUnsupportedOutput, words[0])
		}
	}
	return out, nil
}
