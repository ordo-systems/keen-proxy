package model

import (
	"errors"
	"strconv"
	"strings"
)

// ParseUDPPortRange parses an inclusive destination port range. A single port
// has the same start and end. DNS and QUIC keep their interception policies.
func ParseUDPPortRange(raw string) (start, end uint16, err error) {
	left, right, ranged := strings.Cut(raw, "-")
	if !ranged {
		right = left
	}
	a, errA := strconv.ParseUint(strings.TrimSpace(left), 10, 16)
	b, errB := strconv.ParseUint(strings.TrimSpace(right), 10, 16)
	if errA != nil || errB != nil || a == 0 || a > b {
		return 0, 0, errors.New("expected a port or ascending range within 1-65535")
	}
	if udpPortRangeContains(a, b, 53) || udpPortRangeContains(a, b, 443) {
		return 0, 0, errors.New("UDP ports 53 and 443 are reserved by interception policy")
	}
	return uint16(a), uint16(b), nil
}

func udpPortRangeContains(start, end, port uint64) bool {
	return start <= port && port <= end
}
