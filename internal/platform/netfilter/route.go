package netfilter

import (
	"slices"
	"strings"
)

// TProxyRoute describes the fwmark policy rules and the local default route
// that deliver marked TPROXY packets to the sing-box socket. There is one rule
// per ingress interface: an unscoped rule would also capture router-originated
// sockets whose firmware mark happens to contain Mark.
type TProxyRoute struct {
	Mark       uint32
	Table      int
	Interfaces []string // eligible LAN ingress; installing rules requires at least one and rejects lo
}

// Equal reports whether both routes describe the same kernel objects,
// regardless of the order or repetition of interfaces.
func (r TProxyRoute) Equal(other TProxyRoute) bool {
	return r.Mark == other.Mark && r.Table == other.Table &&
		slices.Equal(r.ingressInterfaces(), other.ingressInterfaces())
}

// ingressInterfaces returns sorted unique names without modifying Interfaces.
func (r TProxyRoute) ingressInterfaces() []string {
	names := make([]string, 0, len(r.Interfaces))
	for _, name := range r.Interfaces {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}
