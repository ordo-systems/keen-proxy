package internal_test

import (
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const modulePrefix = "github.com/ordo-systems/keen-proxy/"

// domainProtocolAllowlist documents the only permitted domain -> protocols edges.
// Any other internal/domain package importing internal/protocols is a layer violation.
var domainProtocolAllowlist = map[string]map[string]bool{
	"internal/domain/model": {
		"internal/protocols/awg":   true,
		"internal/protocols/links": true,
	},
}

func TestArchitectureBoundaries(t *testing.T) {
	graph, err := scanInternalImports(".")
	if err != nil {
		t.Fatalf("scan internal imports: %v", err)
	}

	// Ensure the walker discovered the real package tree rather than passing vacuously.
	requiredPackages := []string{
		"internal/api",
		"internal/demo",
		"internal/domain/journal",
		"internal/domain/model",
		"internal/domain/ruletags",
		"internal/platform/netfilter",
		"internal/protocols/links",
		"internal/runtime/compile",
	}
	for _, pkg := range requiredPackages {
		if _, ok := graph[pkg]; !ok {
			t.Fatalf("import graph missing expected package %q", pkg)
		}
	}
	if _, ok := graph["internal/domain/journal"]["internal/domain/ruletags"]; !ok {
		t.Fatalf("import graph missing expected edge internal/domain/journal -> internal/domain/ruletags (scanner or modulePrefix mismatch)")
	}

	violations := checkArchitectureBoundaries(graph)
	for _, v := range violations {
		t.Error(v)
	}
}

func TestArchitectureBoundaryRulesRejectViolations(t *testing.T) {
	tests := []struct {
		name      string
		graph     map[string]map[string][]string
		wantMatch string
	}{
		{
			name: "domain importing runtime",
			graph: map[string]map[string][]string{
				"internal/domain/journal": {"internal/runtime/compile": {"domain/journal/rules.go"}},
			},
			wantMatch: "internal/domain/journal -> internal/runtime/compile",
		},
		{
			name: "domain importing platform",
			graph: map[string]map[string][]string{
				"internal/domain/lists": {"internal/platform/netfilter": {"domain/lists/x.go"}},
			},
			wantMatch: "internal/domain/lists -> internal/platform/netfilter",
		},
		{
			name: "domain importing api",
			graph: map[string]map[string][]string{
				"internal/domain/model": {"internal/api": {"domain/model/x.go"}},
			},
			wantMatch: "internal/domain/model -> internal/api",
		},
		{
			name: "domain importing demo",
			graph: map[string]map[string][]string{
				"internal/domain/stats": {"internal/demo": {"domain/stats/x.go"}},
			},
			wantMatch: "internal/domain/stats -> internal/demo",
		},
		{
			name: "non-allowlisted domain package importing protocols",
			graph: map[string]map[string][]string{
				"internal/domain/journal": {"internal/protocols/awg": {"domain/journal/x.go"}},
			},
			wantMatch: "internal/domain/journal -> internal/protocols/awg",
		},
		{
			name: "model importing non-allowlisted protocols package",
			graph: map[string]map[string][]string{
				"internal/domain/model": {"internal/protocols/subscription": {"domain/model/x.go"}},
			},
			wantMatch: "internal/domain/model -> internal/protocols/subscription",
		},
		{
			name: "platform importing runtime",
			graph: map[string]map[string][]string{
				"internal/platform/ndms": {"internal/runtime/daemon": {"platform/ndms/x.go"}},
			},
			wantMatch: "internal/platform/ndms -> internal/runtime/daemon",
		},
		{
			name: "platform importing api",
			graph: map[string]map[string][]string{
				"internal/platform/kmods": {"internal/api": {"platform/kmods/x.go"}},
			},
			wantMatch: "internal/platform/kmods -> internal/api",
		},
		{
			name: "platform importing demo",
			graph: map[string]map[string][]string{
				"internal/platform/topology": {"internal/demo": {"platform/topology/x.go"}},
			},
			wantMatch: "internal/platform/topology -> internal/demo",
		},
		{
			name: "protocols importing runtime",
			graph: map[string]map[string][]string{
				"internal/protocols/links": {"internal/runtime/compile": {"protocols/links/x.go"}},
			},
			wantMatch: "internal/protocols/links -> internal/runtime/compile",
		},
		{
			name: "protocols importing api",
			graph: map[string]map[string][]string{
				"internal/protocols/amnezia": {"internal/api": {"protocols/amnezia/x.go"}},
			},
			wantMatch: "internal/protocols/amnezia -> internal/api",
		},
		{
			name: "protocols importing demo",
			graph: map[string]map[string][]string{
				"internal/protocols/subscription": {"internal/demo": {"protocols/subscription/x.go"}},
			},
			wantMatch: "internal/protocols/subscription -> internal/demo",
		},
		{
			name: "demo importing api",
			graph: map[string]map[string][]string{
				"internal/demo": {"internal/api": {"demo/demo.go"}},
			},
			wantMatch: "internal/demo -> internal/api",
		},
		{
			name: "journal transitive platform dependency",
			graph: map[string]map[string][]string{
				"internal/domain/journal": {"internal/domain/model": {"domain/journal/rules.go"}},
				"internal/domain/model":   {"internal/protocols/links": {"domain/model/model.go"}},
				"internal/protocols/links": {
					"internal/platform/publicip": {"protocols/links/x.go"},
				},
			},
			wantMatch: "internal/domain/journal -> internal/domain/model -> internal/protocols/links -> internal/platform/publicip",
		},
		{
			name: "journal transitive runtime dependency",
			graph: map[string]map[string][]string{
				"internal/domain/journal": {"internal/domain/ruletags": {"domain/journal/rules.go"}},
				"internal/domain/ruletags": {
					"internal/runtime/compile": {"domain/ruletags/ruletags.go"},
				},
			},
			wantMatch: "internal/domain/journal -> internal/domain/ruletags -> internal/runtime/compile",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			violations := checkArchitectureBoundaries(tc.graph)
			if len(violations) == 0 {
				t.Fatalf("expected violation containing %q, got none", tc.wantMatch)
			}
			matched := false
			for _, v := range violations {
				if strings.Contains(v, tc.wantMatch) {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("violations %v do not contain %q", violations, tc.wantMatch)
			}
		})
	}

	t.Run("allowlisted model to protocols edges permitted", func(t *testing.T) {
		graph := map[string]map[string][]string{
			"internal/domain/journal": {
				"internal/domain/model":    {"domain/journal/rules.go"},
				"internal/domain/ruletags": {"domain/journal/rules.go"},
			},
			"internal/domain/ruletags": {
				"internal/domain/model": {"domain/ruletags/ruletags.go"},
			},
			"internal/domain/model": {
				"internal/protocols/awg":   {"domain/model/model.go"},
				"internal/protocols/links": {"domain/model/model.go"},
			},
			"internal/protocols/links": {
				"internal/protocols/trusttunnel": {"protocols/links/links.go"},
			},
		}
		if violations := checkArchitectureBoundaries(graph); len(violations) != 0 {
			t.Fatalf("unexpected violations for allowlisted graph: %v", violations)
		}
	})
}

// scanInternalImports parses imports of all non-test Go files under root
// regardless of OS or build tags so platform-specific files are checked too.
func scanInternalImports(root string) (map[string]map[string][]string, error) {
	fset := token.NewFileSet()
	graph := make(map[string]map[string][]string)

	err := filepath.WalkDir(root, func(filePath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name != "." && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}

		relDir, err := filepath.Rel(root, filepath.Dir(filePath))
		if err != nil {
			return err
		}
		pkg := "internal"
		if relDir != "." {
			pkg = path.Join("internal", filepath.ToSlash(relDir))
		}
		if _, ok := graph[pkg]; !ok {
			graph[pkg] = make(map[string][]string)
		}

		parsed, err := parser.ParseFile(fset, filePath, nil, parser.ImportsOnly)
		if err != nil {
			return fmt.Errorf("parse %s: %w", filePath, err)
		}
		relFile := filepath.ToSlash(filePath)
		for _, spec := range parsed.Imports {
			impPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return fmt.Errorf("unquote import in %s: %w", filePath, err)
			}
			if !strings.HasPrefix(impPath, modulePrefix) {
				continue
			}
			target := strings.TrimPrefix(impPath, modulePrefix)
			if !hasLayer(target, "internal") {
				continue
			}
			files := graph[pkg][target]
			if !slices.Contains(files, relFile) {
				graph[pkg][target] = append(files, relFile)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	for _, imports := range graph {
		for target, files := range imports {
			slices.Sort(files)
			imports[target] = files
		}
	}
	return graph, nil
}

func checkArchitectureBoundaries(graph map[string]map[string][]string) []string {
	var violations []string

	pkgs := make([]string, 0, len(graph))
	for pkg := range graph {
		pkgs = append(pkgs, pkg)
	}
	slices.Sort(pkgs)

	for _, pkg := range pkgs {
		imports := graph[pkg]
		targets := make([]string, 0, len(imports))
		for target := range imports {
			targets = append(targets, target)
		}
		slices.Sort(targets)

		for _, target := range targets {
			if reason := forbiddenDirectImport(pkg, target); reason != "" {
				violations = append(violations, fmt.Sprintf(
					"layer boundary violation (%s): %s -> %s (in %s)",
					reason, pkg, target, strings.Join(imports[target], ", "),
				))
			}
		}
	}

	violations = append(violations, checkTransitiveForbidden(
		graph,
		"internal/domain/journal",
		[]string{"internal/runtime", "internal/platform"},
	)...)

	return violations
}

func forbiddenDirectImport(pkg, target string) string {
	switch {
	case hasLayer(pkg, "internal/domain"):
		if hasLayer(target, "internal/runtime") ||
			hasLayer(target, "internal/platform") ||
			hasLayer(target, "internal/api") ||
			hasLayer(target, "internal/demo") {
			return "domain must not import runtime, platform, api, or demo"
		}
		if hasLayer(target, "internal/protocols") {
			if !domainProtocolAllowlist[pkg][target] {
				return "domain must not import protocols outside the documented model -> protocols/{awg,links} allowlist"
			}
		}
	case hasLayer(pkg, "internal/platform"):
		if hasLayer(target, "internal/runtime") ||
			hasLayer(target, "internal/api") ||
			hasLayer(target, "internal/demo") {
			return "platform must not import runtime, api, or demo"
		}
	case hasLayer(pkg, "internal/protocols"):
		if hasLayer(target, "internal/runtime") ||
			hasLayer(target, "internal/api") ||
			hasLayer(target, "internal/demo") {
			return "protocols must not import runtime, api, or demo"
		}
	case hasLayer(pkg, "internal/demo"):
		if hasLayer(target, "internal/api") {
			return "demo must not import api"
		}
	}
	return ""
}

func checkTransitiveForbidden(graph map[string]map[string][]string, start string, forbiddenLayers []string) []string {
	if _, ok := graph[start]; !ok {
		return nil
	}

	visited := map[string]bool{start: true}
	parent := map[string]string{}
	queue := []string{start}
	var violations []string

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		neighbors := make([]string, 0, len(graph[cur]))
		for next := range graph[cur] {
			neighbors = append(neighbors, next)
		}
		slices.Sort(neighbors)

		for _, next := range neighbors {
			if visited[next] {
				continue
			}
			visited[next] = true
			parent[next] = cur
			queue = append(queue, next)

			for _, layer := range forbiddenLayers {
				if hasLayer(next, layer) {
					violations = append(violations, fmt.Sprintf(
						"transitive boundary violation: %s must not depend on %s (path: %s)",
						start, layer, formatDependencyPath(start, next, parent),
					))
					break
				}
			}
		}
	}

	return violations
}

func formatDependencyPath(start, end string, parent map[string]string) string {
	chain := []string{end}
	for cur := end; cur != start; {
		prev, ok := parent[cur]
		if !ok {
			break
		}
		chain = append(chain, prev)
		cur = prev
	}
	slices.Reverse(chain)
	return strings.Join(chain, " -> ")
}

func hasLayer(pkg, layer string) bool {
	return pkg == layer || strings.HasPrefix(pkg, layer+"/")
}
