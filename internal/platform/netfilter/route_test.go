package netfilter

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTProxyRouteEqualComparesKernelObjects(t *testing.T) {
	names := []string{"br2", "br0", "br2", ""}
	route := TProxyRoute{Mark: 0x2000, Table: 120, Interfaces: names}
	same := TProxyRoute{Mark: 0x2000, Table: 120, Interfaces: []string{"br0", " br2 "}}
	assert.True(t, route.Equal(same))
	assert.True(t, same.Equal(route))
	assert.Equal(t, []string{"br2", "br0", "br2", ""}, names, "comparison modified the caller's interfaces")

	for name, other := range map[string]TProxyRoute{
		"mark":       {Mark: 0x4000, Table: 120, Interfaces: same.Interfaces},
		"table":      {Mark: 0x2000, Table: 121, Interfaces: same.Interfaces},
		"interfaces": {Mark: 0x2000, Table: 120, Interfaces: []string{"br0"}},
		"unscoped":   {Mark: 0x2000, Table: 120},
	} {
		assert.False(t, route.Equal(other), name)
	}
}
