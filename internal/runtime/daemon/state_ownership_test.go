package daemon

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"strconv"
	"strings"
	"testing"
)

type guardedRuntimeSpec struct {
	daemonField string
	typeName    string
	ownerFile   string
	fields      map[string]bool
}

func loadGuardedRuntimeSpecs(t *testing.T) []*guardedRuntimeSpec {
	t.Helper()
	specs := []*guardedRuntimeSpec{
		{daemonField: "failover", typeName: "failoverRuntime", ownerFile: "failover_state.go"},
		{daemonField: "apply", typeName: "applyRuntime", ownerFile: "apply_state.go"},
		{daemonField: "subscriptions", typeName: "subscriptionRuntime", ownerFile: "subscription_state.go"},
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "daemon_state.go", nil, 0)
	if err != nil {
		t.Fatalf("parse daemon_state.go: %v", err)
	}
	structs := extractStructFields(file)
	for _, spec := range specs {
		fields, ok := structs[spec.typeName]
		if !ok || len(fields) == 0 {
			t.Fatalf("daemon_state.go missing non-empty struct definition for %s", spec.typeName)
		}
		spec.fields = fields
	}
	return specs
}

func extractStructFields(file *ast.File) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok || st.Fields == nil {
				continue
			}
			fields := map[string]bool{}
			for _, f := range st.Fields.List {
				for _, name := range f.Names {
					fields[name.Name] = true
				}
			}
			out[ts.Name.Name] = fields
		}
	}
	return out
}

func unwrapParens(expr ast.Expr) ast.Expr {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = p.X
	}
}

func unwrapTypeIdent(expr ast.Expr) (ident *ast.Ident, isPtr bool) {
	for {
		expr = unwrapParens(expr)
		star, ok := expr.(*ast.StarExpr)
		if !ok {
			break
		}
		isPtr = true
		expr = star.X
	}
	ident, _ = expr.(*ast.Ident)
	return ident, isPtr
}

// packageTypeIndex captures package-level type and function metadata needed to
// resolve aliases of Daemon and infer variable types from function/method calls.
type packageTypeIndex struct {
	aliasTargets  map[string]string
	funcReturns   map[string]map[string]bool
	methodReturns map[string]map[string]bool
	importNames   map[string]bool
}

func buildPackageTypeIndex(files []*ast.File) *packageTypeIndex {
	idx := &packageTypeIndex{
		aliasTargets:  map[string]string{},
		funcReturns:   map[string]map[string]bool{},
		methodReturns: map[string]map[string]bool{},
		importNames:   map[string]bool{},
	}
	for _, file := range files {
		if file == nil {
			continue
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				collectGenDeclTypeIndex(idx, d)
			case *ast.FuncDecl:
				collectFuncDeclTypeIndex(idx, d)
			}
		}
	}
	return idx
}

func collectGenDeclTypeIndex(idx *packageTypeIndex, decl *ast.GenDecl) {
	switch decl.Tok {
	case token.TYPE:
		for _, spec := range decl.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok || !ts.Assign.IsValid() {
				continue
			}
			if ident, _ := unwrapTypeIdent(ts.Type); ident != nil {
				idx.aliasTargets[ts.Name.Name] = ident.Name
			}
		}
	case token.IMPORT:
		for _, spec := range decl.Specs {
			imp, ok := spec.(*ast.ImportSpec)
			if !ok {
				continue
			}
			if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
				idx.importNames[imp.Name.Name] = true
				continue
			}
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil || path == "" {
				continue
			}
			if slash := strings.LastIndex(path, "/"); slash >= 0 {
				path = path[slash+1:]
			}
			if dot := strings.IndexByte(path, '.'); dot >= 0 {
				path = path[:dot]
			}
			if path != "" {
				idx.importNames[path] = true
			}
		}
	}
}

func collectFuncDeclTypeIndex(idx *packageTypeIndex, decl *ast.FuncDecl) {
	if decl == nil || decl.Name == nil || decl.Type == nil || decl.Type.Results == nil {
		return
	}
	if len(decl.Type.Results.List) != 1 || len(decl.Type.Results.List[0].Names) > 1 {
		return
	}
	ident, _ := unwrapTypeIdent(decl.Type.Results.List[0].Type)
	if ident == nil || functionHasTypeParams(decl) {
		return
	}
	table := idx.funcReturns
	if decl.Recv != nil && len(decl.Recv.List) > 0 {
		table = idx.methodReturns
	}
	if table[decl.Name.Name] == nil {
		table[decl.Name.Name] = map[string]bool{}
	}
	table[decl.Name.Name][ident.Name] = true
}

func functionHasTypeParams(decl *ast.FuncDecl) bool {
	if decl.Type != nil && decl.Type.TypeParams != nil && len(decl.Type.TypeParams.List) > 0 {
		return true
	}
	if decl.Recv == nil {
		return false
	}
	generic := false
	ast.Inspect(decl.Recv, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.IndexExpr, *ast.IndexListExpr:
			generic = true
			return false
		}
		return !generic
	})
	return generic
}

func (idx *packageTypeIndex) isDaemonTypeName(name string) bool {
	seen := map[string]bool{}
	for name != "" {
		if name == "Daemon" {
			return true
		}
		if seen[name] {
			return false
		}
		seen[name] = true
		name = idx.aliasTargets[name]
	}
	return false
}

func (idx *packageTypeIndex) isNonDaemonTypeName(name string) bool {
	return name != "" && !idx.isDaemonTypeName(name)
}

func singleReturnTypeName(table map[string]map[string]bool, name string) string {
	types := table[name]
	if len(types) != 1 {
		return ""
	}
	for typ := range types {
		return typ
	}
	return ""
}

func (idx *packageTypeIndex) callReturnTypeName(call *ast.CallExpr) string {
	if call == nil {
		return ""
	}
	switch fun := unwrapParens(call.Fun).(type) {
	case *ast.Ident:
		return singleReturnTypeName(idx.funcReturns, fun.Name)
	case *ast.SelectorExpr:
		if base, ok := unwrapParens(fun.X).(*ast.Ident); ok && idx.importNames[base.Name] {
			return ""
		}
		return singleReturnTypeName(idx.methodReturns, fun.Sel.Name)
	}
	return ""
}

func checkDaemonNamedSubStates(t *testing.T, specs []*guardedRuntimeSpec) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "daemon.go", nil, 0)
	if err != nil {
		t.Fatalf("parse daemon.go: %v", err)
	}
	for _, v := range checkDaemonStruct(file, specs) {
		t.Error(v)
	}
}

func checkDaemonStruct(file *ast.File, specs []*guardedRuntimeSpec) []string {
	var daemonStruct *ast.StructType
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok || ts.Name.Name != "Daemon" {
				continue
			}
			if st, ok := ts.Type.(*ast.StructType); ok {
				daemonStruct = st
			}
		}
	}
	if daemonStruct == nil || daemonStruct.Fields == nil {
		return []string{"daemon.go missing Daemon struct definition"}
	}

	type fieldType struct {
		name  string
		isPtr bool
	}
	named := map[string]fieldType{}
	embedded := map[string]fieldType{}
	for _, f := range daemonStruct.Fields.List {
		ident, isPtr := unwrapTypeIdent(f.Type)
		if ident == nil {
			continue
		}
		if len(f.Names) == 0 {
			embedded[ident.Name] = fieldType{name: ident.Name, isPtr: isPtr}
			continue
		}
		for _, name := range f.Names {
			named[name.Name] = fieldType{name: ident.Name, isPtr: isPtr}
		}
	}

	var violations []string
	for _, spec := range specs {
		if emb, ok := embedded[spec.typeName]; ok {
			got := emb.name
			if emb.isPtr {
				got = "*" + got
			}
			violations = append(violations, fmt.Sprintf("Daemon anonymously embeds %s; must use named field %s", got, spec.daemonField))
		}
		got, ok := named[spec.daemonField]
		if !ok || got.name != spec.typeName || got.isPtr {
			gotDesc := got.name
			if got.isPtr {
				gotDesc = "*" + gotDesc
			}
			violations = append(violations, fmt.Sprintf("Daemon.%s has type %q, want %s", spec.daemonField, gotDesc, spec.typeName))
		}
	}
	return violations
}

func collectAllowedTypeIdents(fileName string, file *ast.File, byType map[string]*guardedRuntimeSpec) map[*ast.Ident]bool {
	allowed := map[*ast.Ident]bool{}
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, s := range gen.Specs {
			ts, ok := s.(*ast.TypeSpec)
			if !ok {
				continue
			}
			if fileName == "daemon_state.go" {
				if _, guarded := byType[ts.Name.Name]; guarded {
					allowed[ts.Name] = true
				}
			}
			if fileName == "daemon.go" && ts.Name.Name == "Daemon" {
				st, ok := ts.Type.(*ast.StructType)
				if !ok || st.Fields == nil {
					continue
				}
				for _, f := range st.Fields.List {
					ident, isPtr := unwrapTypeIdent(f.Type)
					if ident == nil || isPtr || len(f.Names) != 1 {
						continue
					}
					if spec, guarded := byType[ident.Name]; guarded && f.Names[0].Name == spec.daemonField {
						allowed[ident] = true
					}
				}
			}
		}
	}
	return allowed
}

func recordNonDaemonFieldList(list *ast.FieldList, nonDaemon map[string]bool, typeIndex *packageTypeIndex) {
	if list == nil {
		return
	}
	for _, f := range list.List {
		ident, _ := unwrapTypeIdent(f.Type)
		isNonDaemon := ident != nil && typeIndex.isNonDaemonTypeName(ident.Name)
		for _, name := range f.Names {
			if isNonDaemon {
				nonDaemon[name.Name] = true
			} else {
				delete(nonDaemon, name.Name)
			}
		}
	}
}

func exprTypeName(expr ast.Expr, typeIndex *packageTypeIndex) string {
	expr = unwrapParens(expr)
	if unary, ok := expr.(*ast.UnaryExpr); ok && unary.Op == token.AND {
		return exprTypeName(unary.X, typeIndex)
	}
	switch e := expr.(type) {
	case *ast.CompositeLit:
		if ident, _ := unwrapTypeIdent(e.Type); ident != nil {
			return ident.Name
		}
	case *ast.CallExpr:
		return typeIndex.callReturnTypeName(e)
	}
	return ""
}

func inspectFileStateOwnership(fset *token.FileSet, fileName string, file *ast.File, specs []*guardedRuntimeSpec, typeIndex *packageTypeIndex) (violations []string, methodCalls map[string]int) {
	methodCalls = map[string]int{}
	byField := make(map[string]*guardedRuntimeSpec, len(specs))
	byType := make(map[string]*guardedRuntimeSpec, len(specs))
	for _, spec := range specs {
		byField[spec.daemonField] = spec
		byType[spec.typeName] = spec
	}
	allowedTypeIdents := collectAllowedTypeIdents(fileName, file, byType)
	handledTypeIdents := map[*ast.Ident]bool{}

	var stack []ast.Node
	var scopes []map[string]bool
	currentNonDaemon := func() map[string]bool {
		if len(scopes) == 0 {
			return nil
		}
		return scopes[len(scopes)-1]
	}
	pushScope := func() map[string]bool {
		next := map[string]bool{}
		if prev := currentNonDaemon(); prev != nil {
			maps.Copy(next, prev)
		}
		scopes = append(scopes, next)
		return next
	}

	var walk func(n ast.Node)
	walk = func(n ast.Node) {
		if n == nil {
			return
		}
		pushedScope := false
		switch node := n.(type) {
		case *ast.FuncDecl:
			scope := pushScope()
			pushedScope = true
			recordNonDaemonFieldList(node.Recv, scope, typeIndex)
			if node.Type != nil {
				recordNonDaemonFieldList(node.Type.Params, scope, typeIndex)
			}
			if node.Recv != nil && len(node.Recv.List) > 0 {
				if ident, _ := unwrapTypeIdent(node.Recv.List[0].Type); ident != nil {
					if spec, guarded := byType[ident.Name]; guarded && fileName != spec.ownerFile {
						handledTypeIdents[ident] = true
						pos := fset.Position(node.Name.Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: method %s on %s declared outside %s", fileName, pos.Line, node.Name.Name, spec.typeName, spec.ownerFile))
					}
				}
			}
		case *ast.FuncLit:
			scope := pushScope()
			pushedScope = true
			if node.Type != nil {
				recordNonDaemonFieldList(node.Type.Params, scope, typeIndex)
			}
		case *ast.BlockStmt:
			pushScope()
			pushedScope = true
		case *ast.ValueSpec:
			if scope := currentNonDaemon(); scope != nil {
				ident, _ := unwrapTypeIdent(node.Type)
				for i, name := range node.Names {
					typeName := ""
					if ident != nil {
						typeName = ident.Name
					} else if i < len(node.Values) {
						typeName = exprTypeName(node.Values[i], typeIndex)
					}
					if typeIndex.isNonDaemonTypeName(typeName) {
						scope[name.Name] = true
					} else if typeIndex.isDaemonTypeName(typeName) {
						delete(scope, name.Name)
					}
				}
			}
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE {
				if scope := currentNonDaemon(); scope != nil && len(node.Lhs) == len(node.Rhs) {
					for i, lhs := range node.Lhs {
						lhsIdent, ok := lhs.(*ast.Ident)
						if !ok {
							continue
						}
						typeName := exprTypeName(node.Rhs[i], typeIndex)
						if typeIndex.isNonDaemonTypeName(typeName) {
							scope[lhsIdent.Name] = true
						} else {
							delete(scope, lhsIdent.Name)
						}
					}
				}
			}
		case *ast.CompositeLit:
			if ident, _ := unwrapTypeIdent(node.Type); ident != nil {
				if spec, guarded := byType[ident.Name]; guarded && fileName != spec.ownerFile {
					handledTypeIdents[ident] = true
					pos := fset.Position(node.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: composite literal %s{} outside %s (use constructor)", fileName, pos.Line, spec.typeName, spec.ownerFile))
				}
			}
		case *ast.Ident:
			if spec, guarded := byType[node.Name]; guarded && fileName != spec.ownerFile && !allowedTypeIdents[node] && !handledTypeIdents[node] {
				pos := fset.Position(node.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d: forbidden type reference %s outside %s", fileName, pos.Line, spec.typeName, spec.ownerFile))
			}
		case *ast.SelectorExpr:
			if spec, guarded := byField[node.Sel.Name]; guarded && fileName != spec.ownerFile {
				base := unwrapParens(node.X)
				if baseIdent, ok := base.(*ast.Ident); ok {
					if scope := currentNonDaemon(); scope != nil && scope[baseIdent.Name] {
						break
					}
				}
				// Find the immediate non-ParenExpr parent of this sub-state selector.
				child := ast.Node(node)
				parentIdx := len(stack) - 1
				for parentIdx >= 0 {
					if _, isParen := stack[parentIdx].(*ast.ParenExpr); !isParen {
						break
					}
					child = stack[parentIdx]
					parentIdx--
				}
				if parentIdx >= 0 {
					if outer, ok := stack[parentIdx].(*ast.SelectorExpr); ok && outer.X == child {
						if spec.fields[outer.Sel.Name] {
							pos := fset.Position(outer.Sel.Pos())
							violations = append(violations, fmt.Sprintf("%s:%d: direct field access %s.%s outside %s", fileName, pos.Line, spec.daemonField, outer.Sel.Name, spec.ownerFile))
							break
						}
						// A non-field selector on the sub-state must be immediately invoked as a method call.
						outerChild := ast.Node(outer)
						outerParentIdx := parentIdx - 1
						for outerParentIdx >= 0 {
							if _, isParen := stack[outerParentIdx].(*ast.ParenExpr); !isParen {
								break
							}
							outerChild = stack[outerParentIdx]
							outerParentIdx--
						}
						if outerParentIdx >= 0 {
							if call, ok := stack[outerParentIdx].(*ast.CallExpr); ok && call.Fun == outerChild {
								methodCalls[spec.daemonField]++
								break
							}
						}
					}
				}
				pos := fset.Position(node.Sel.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d: non-method-call access to %s outside %s", fileName, pos.Line, spec.daemonField, spec.ownerFile))
			}
		}

		stack = append(stack, n)
		ast.Inspect(n, func(child ast.Node) bool {
			if child == nil || child == n {
				return true
			}
			walk(child)
			return false
		})
		stack = stack[:len(stack)-1]
		if pushedScope {
			scopes = scopes[:len(scopes)-1]
		}
	}

	walk(file)
	return violations, methodCalls
}

func TestStateOwnership(t *testing.T) {
	specs := loadGuardedRuntimeSpecs(t)
	checkDaemonNamedSubStates(t, specs)

	// Anti-vacuity: verify sentinel fields were discovered dynamically from daemon_state.go.
	sentinels := map[string]string{
		"failoverRuntime":     "active",
		"applyRuntime":        "unsaved",
		"subscriptionRuntime": "subs",
	}
	for _, spec := range specs {
		wantField := sentinels[spec.typeName]
		if !spec.fields[wantField] {
			t.Fatalf("%s field map missing expected field %q (got %d fields)", spec.typeName, wantField, len(spec.fields))
		}
	}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read daemon directory: %v", err)
	}

	fset := token.NewFileSet()
	var parsedPackage struct {
		names []string
		files []*ast.File
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		parsedPackage.names = append(parsedPackage.names, name)
		parsedPackage.files = append(parsedPackage.files, file)
	}
	typeIndex := buildPackageTypeIndex(parsedPackage.files)

	totalMethodCalls := map[string]int{}
	scannedFiles := 0
	for i, file := range parsedPackage.files {
		name := parsedPackage.names[i]
		scannedFiles++
		violations, calls := inspectFileStateOwnership(fset, name, file, specs, typeIndex)
		for _, v := range violations {
			t.Error(v)
		}
		for k, count := range calls {
			totalMethodCalls[k] += count
		}
	}

	if scannedFiles < 10 {
		t.Fatalf("scanned only %d production Go files; expected full daemon package", scannedFiles)
	}
	for _, spec := range specs {
		if totalMethodCalls[spec.daemonField] == 0 {
			t.Errorf("anti-vacuity: observed 0 production method calls on d.%s outside %s", spec.daemonField, spec.ownerFile)
		}
	}
}

func TestStateOwnershipRejectsDirectFieldAccess(t *testing.T) {
	specs := loadGuardedRuntimeSpecs(t)

	tests := []struct {
		name      string
		fileName  string
		body      string
		wantMatch string
	}{
		{
			name:      "direct failover field write",
			fileName:  "synthetic.go",
			body:      "d.failover.active = nil",
			wantMatch: "direct field access failover.active outside failover_state.go",
		},
		{
			name:      "direct apply field write",
			fileName:  "synthetic.go",
			body:      "d.apply.unsaved = nil",
			wantMatch: "direct field access apply.unsaved outside apply_state.go",
		},
		{
			name:      "direct subscriptions field write",
			fileName:  "synthetic.go",
			body:      "d.subscriptions.subs = nil",
			wantMatch: "direct field access subscriptions.subs outside subscription_state.go",
		},
		{
			name:      "address of apply field",
			fileName:  "synthetic.go",
			body:      "s := &d.apply.retiredTags; _ = s",
			wantMatch: "direct field access apply.retiredTags outside apply_state.go",
		},
		{
			name:      "chained method call on atomic apply field",
			fileName:  "synthetic.go",
			body:      "_ = d.apply.activeRouteMetadata.Load()",
			wantMatch: "direct field access apply.activeRouteMetadata outside apply_state.go",
		},
		{
			name:      "chained mutex lock on subscriptions field",
			fileName:  "synthetic.go",
			body:      "d.subscriptions.installationSecretMu.Lock()",
			wantMatch: "direct field access subscriptions.installationSecretMu outside subscription_state.go",
		},
		{
			name:      "parenthesized apply receiver direct field write",
			fileName:  "synthetic.go",
			body:      "(d.apply).unsaved = nil",
			wantMatch: "direct field access apply.unsaved outside apply_state.go",
		},
		{
			name:      "local pointer alias to apply sub-state",
			fileName:  "synthetic.go",
			body:      "a := &d.apply; a.unsaved = nil",
			wantMatch: "non-method-call access to apply outside apply_state.go",
		},
		{
			name:      "local pointer alias to subscriptions sub-state",
			fileName:  "synthetic.go",
			body:      "s := &d.subscriptions; s.installationSecretMu.Lock()",
			wantMatch: "non-method-call access to subscriptions outside subscription_state.go",
		},
		{
			name:      "local pointer alias to failover sub-state",
			fileName:  "synthetic.go",
			body:      "f := &d.failover; delete(f.active, \"id\")",
			wantMatch: "non-method-call access to failover outside failover_state.go",
		},
		{
			name:      "composite literal outside owner file",
			fileName:  "daemon.go",
			body:      "_ = applyRuntime{unsaved: nil}",
			wantMatch: "composite literal applyRuntime{} outside apply_state.go",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			src := "package daemon\nfunc synthetic(d *Daemon) {\n\t" + tc.body + "\n}\n"
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, tc.fileName, src, 0)
			if err != nil {
				t.Fatalf("parse synthetic source: %v", err)
			}
			violations, _ := inspectFileStateOwnership(fset, tc.fileName, file, specs, buildPackageTypeIndex([]*ast.File{file}))
			if len(violations) == 0 {
				t.Fatalf("expected violation matching %q, got none", tc.wantMatch)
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

	t.Run("typed helper parameter outside owner file", func(t *testing.T) {
		src := "package daemon\nfunc helper(a *applyRuntime) { a.unsaved = nil }\n"
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "synthetic.go", src, 0)
		if err != nil {
			t.Fatalf("parse synthetic source: %v", err)
		}
		violations, _ := inspectFileStateOwnership(fset, "synthetic.go", file, specs, buildPackageTypeIndex([]*ast.File{file}))
		const want = "forbidden type reference applyRuntime outside apply_state.go"
		if len(violations) != 1 || !strings.Contains(violations[0], want) {
			t.Fatalf("violations = %v, want match for %q", violations, want)
		}
	})

	t.Run("struct field holding guarded runtime outside Daemon", func(t *testing.T) {
		src := "package daemon\ntype leak struct { s *subscriptionRuntime }\n"
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "synthetic.go", src, 0)
		if err != nil {
			t.Fatalf("parse synthetic source: %v", err)
		}
		violations, _ := inspectFileStateOwnership(fset, "synthetic.go", file, specs, buildPackageTypeIndex([]*ast.File{file}))
		const want = "forbidden type reference subscriptionRuntime outside subscription_state.go"
		if len(violations) != 1 || !strings.Contains(violations[0], want) {
			t.Fatalf("violations = %v, want match for %q", violations, want)
		}
	})

	t.Run("method declaration outside owner file", func(t *testing.T) {
		src := "package daemon\nfunc (a *applyRuntime) leak() {}\n"
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "synthetic.go", src, 0)
		if err != nil {
			t.Fatalf("parse synthetic source: %v", err)
		}
		violations, _ := inspectFileStateOwnership(fset, "synthetic.go", file, specs, buildPackageTypeIndex([]*ast.File{file}))
		const want = "method leak on applyRuntime declared outside apply_state.go"
		if len(violations) != 1 || !strings.Contains(violations[0], want) {
			t.Fatalf("violations = %v, want match for %q", violations, want)
		}
	})

	t.Run("anonymous pointer embedding on Daemon rejected", func(t *testing.T) {
		src := `package daemon
type Daemon struct {
	*applyRuntime
	failover      failoverRuntime
	subscriptions subscriptionRuntime
}
`
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "daemon.go", src, 0)
		if err != nil {
			t.Fatalf("parse synthetic daemon.go: %v", err)
		}
		violations := checkDaemonStruct(file, specs)
		const want = "Daemon anonymously embeds *applyRuntime; must use named field apply"
		matched := false
		for _, v := range violations {
			if strings.Contains(v, want) {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("violations = %v, want match for %q", violations, want)
		}
	})

	t.Run("method calls are allowed and counted", func(t *testing.T) {
		src := `package daemon
func allowed(d *Daemon) {
	_ = d.failover.activeLocked("id")
	_ = d.apply.unsavedLocked()
	d.subscriptions.wake()
}
`
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "synthetic.go", src, 0)
		if err != nil {
			t.Fatalf("parse synthetic source: %v", err)
		}
		violations, calls := inspectFileStateOwnership(fset, "synthetic.go", file, specs, buildPackageTypeIndex([]*ast.File{file}))
		if len(violations) != 0 {
			t.Fatalf("unexpected violations for method calls: %v", violations)
		}
		for _, field := range []string{"failover", "apply", "subscriptions"} {
			if calls[field] != 1 {
				t.Errorf("calls[%q] = %d, want 1", field, calls[field])
			}
		}
	})

	t.Run("type alias to Daemon direct field access rejected", func(t *testing.T) {
		src := `package daemon
type auditDaemon = Daemon
func auditAlias(d *auditDaemon) {
	d.apply.unsaved = nil
}
`
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "synthetic.go", src, 0)
		if err != nil {
			t.Fatalf("parse synthetic source: %v", err)
		}
		violations, _ := inspectFileStateOwnership(fset, "synthetic.go", file, specs, buildPackageTypeIndex([]*ast.File{file}))
		const want = "direct field access apply.unsaved outside apply_state.go"
		if len(violations) != 1 || !strings.Contains(violations[0], want) {
			t.Fatalf("violations = %v, want match for %q", violations, want)
		}
	})

	t.Run("function returning unrelated struct with apply field is not Daemon", func(t *testing.T) {
		src := `package daemon
type auditTask struct {
	apply bool
}
func auditNewTask() *auditTask {
	return &auditTask{}
}
func auditReadTask() bool {
	task := auditNewTask()
	return task.apply
}
`
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "synthetic.go", src, 0)
		if err != nil {
			t.Fatalf("parse synthetic source: %v", err)
		}
		violations, _ := inspectFileStateOwnership(fset, "synthetic.go", file, specs, buildPackageTypeIndex([]*ast.File{file}))
		if len(violations) != 0 {
			t.Fatalf("unexpected violations: %v", violations)
		}
	})
}
