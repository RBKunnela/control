package main

import (
	"fmt"
	"go/ast"
	goimporter "go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/internal/brand"
)

// reviewReaders are the files of this command that may import the reviews
// log: the review command, the history and the incident export's reading of
// its inputs. A review grants nothing, so no file of react, the stop lists,
// approvals, pause or a plane reads it.
var reviewReaders = []string{"findings_review.go", "findings_review_sign.go", "findings_history.go", "incident_inputs.go"}

// TestOnlyTheReviewCommandsImportTheReviewsLog parses every non-test file
// of this command and refuses an import of the reviews log or its format
// outside reviewReaders.
func TestOnlyTheReviewCommandsImportTheReviewsLog(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	importers := 0
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if path != brand.ModulePath+"/internal/reviewlog" && !strings.HasPrefix(path, brand.ModulePath+"/internal/reviewlog/") {
				continue
			}
			importers++
			if !slices.Contains(reviewReaders, name) {
				t.Errorf("%s imports %s; only the review commands read reviews", name, path)
			}
		}
	}
	if importers == 0 {
		t.Fatal("no file imports the reviews log; the check examined nothing")
	}
}

// TestNoReactionApprovalOrPlaneCodeReachesTheReviewsLog: neither the
// reaction, the stop list, the approvals nor the operators' authority
// packages reach the reviews log, on this platform or on Windows.
func TestNoReactionApprovalOrPlaneCodeReachesTheReviewsLog(t *testing.T) {
	pkgs := []string{"internal/reaction/...", "internal/approvals/...", "internal/operators/...", "internal/gateway/...", "internal/pause/..."}
	for _, goos := range []string{"darwin", "linux", "windows"} {
		args := []string{"list", "-deps", "-f", "{{.ImportPath}}"}
		for _, p := range pkgs {
			args = append(args, brand.ModulePath+"/"+p)
		}
		cmd := exec.Command("go", args...)
		cmd.Env = append(os.Environ(), "GOOS="+goos)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("GOOS=%s go list -deps: %v", goos, err)
		}
		deps := strings.Fields(string(out))
		if !slices.Contains(deps, brand.ModulePath+"/internal/reaction/stoplist") || !slices.Contains(deps, brand.ModulePath+"/internal/approvals") {
			t.Fatalf("GOOS=%s: go list -deps reached %d package(s) and not the stop list and approvals; nothing was examined", goos, len(deps))
		}
		for _, dep := range deps {
			if dep == brand.ModulePath+"/internal/reviewlog" || strings.HasPrefix(dep, brand.ModulePath+"/internal/reviewlog/") {
				t.Errorf("GOOS=%s: %s is reached", goos, dep)
			}
		}
	}
}

// reachRoots are the prefixes of the files of this command whose code may
// not reach a review: react, the stop lists, approvals, the console, which
// answers approvals and writes pauses, the hook and notices, and the plane's
// pause, routes, runs and supervise.
var reachRoots = []string{"react", "stops", "approvals", "console", "hook", "notify", "pause", "route", "runs", "supervise"}

func isReachRoot(name string) bool {
	return slices.ContainsFunc(reachRoots, func(p string) bool { return strings.HasPrefix(name, p) })
}

// rootsWithoutAFile is every reach root prefix no name of names starts with.
func rootsWithoutAFile(names []string) []string {
	var missing []string
	for _, p := range reachRoots {
		if !slices.ContainsFunc(names, func(name string) bool { return strings.HasPrefix(name, p) }) {
			missing = append(missing, p)
		}
	}
	return missing
}

func isReviewsLog(path string) bool {
	return path == brand.ModulePath+"/internal/reviewlog" || strings.HasPrefix(path, brand.ModulePath+"/internal/reviewlog/")
}

// exportData maps every package this command imports, directly or not, to
// the export data the go command built for it.
func exportData(t *testing.T) map[string]string {
	t.Helper()
	out, err := exec.Command("go", "list", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}", ".").Output()
	if err != nil {
		t.Fatalf("go list -export: %v", err)
	}
	export := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if path, file, ok := strings.Cut(line, "\t"); ok && file != "" {
			export[path] = file
		}
	}
	if export[brand.ModulePath+"/internal/reviewlog"] == "" {
		t.Fatal("go list named no export data for the reviews log, so nothing would be checked")
	}
	return export
}

// checkMain type-checks srcs, file names to sources, as package main.
func checkMain(export map[string]string, srcs map[string]string) (*token.FileSet, map[string]*ast.File, *types.Info, *types.Package, error) {
	fset := token.NewFileSet()
	imp := goimporter.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		file, ok := export[path]
		if !ok {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(file) //nolint:gosec // G304: a file the go command named
	})
	files := map[string]*ast.File{}
	var list []*ast.File
	for _, name := range slices.Sorted(maps.Keys(srcs)) {
		f, err := parser.ParseFile(fset, name, srcs[name], parser.SkipObjectResolution)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		files[name], list = f, append(list, f)
	}
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}, Defs: map[*ast.Ident]types.Object{}}
	pkg, err := (&types.Config{Importer: imp}).Check("main", fset, list, info)
	return fset, files, info, pkg, err
}

// declaration is one top-level declaration of a file.
type declaration struct {
	file     string
	pos, end token.Pos
	node     ast.Decl
}

// reachingPackages is every package of this module this command imports,
// directly or not, whose own dependencies include the reviews log; the
// command itself is one of them.
func reachingPackages(t *testing.T) map[string]bool {
	t.Helper()
	out, err := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}{{range .Deps}} {{.}}{{end}}", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	reaching := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && strings.HasPrefix(fields[0], brand.ModulePath+"/") && slices.ContainsFunc(fields[1:], isReviewsLog) {
			reaching[fields[0]] = true
		}
	}
	if !reaching[brand.ModulePath+"/cmd/"+brand.CLI] {
		t.Fatalf("go list named no dependency of this command on the reviews log among %d package(s); nothing would be checked", len(reaching))
	}
	return reaching
}

// reviewReach follows, from every top-level declaration of a reach root's
// file, the package's own objects each declaration uses, and from a
// package-level variable each declaration that may change it, and returns each
// path that ends in a declaration of a review file, in a use of the reviews
// log or in a use of a package reaching names. A call through an interface
// or a function value is followed only to where the value is made or
// assigned.
func reviewReach(fset *token.FileSet, files map[string]*ast.File, info *types.Info, pkg *types.Package, reaching map[string]bool) []string {
	decls := topDeclarations(files)
	edges, logUse := useGraph(decls, info, pkg, reaching)
	from := make([]int, len(decls))
	var queue []int
	for i, d := range decls {
		from[i] = -2
		if isReachRoot(d.file) {
			from[i], queue = -1, append(queue, i)
		}
	}
	var found []string
	for len(queue) > 0 {
		i := queue[0]
		queue = queue[1:]
		if slices.Contains(reviewReaders, decls[i].file) || logUse[i] != "" {
			found = append(found, reachPath(fset, decls, from, i, logUse[i]))
			continue
		}
		for _, j := range edges[i] {
			if from[j] == -2 {
				from[j], queue = i, append(queue, j)
			}
		}
	}
	slices.Sort(found)
	return found
}

// topDeclarations is every top-level declaration of files, in order of
// position.
func topDeclarations(files map[string]*ast.File) []declaration {
	var decls []declaration
	for name, f := range files {
		for _, d := range f.Decls {
			decls = append(decls, declaration{file: name, pos: d.Pos(), end: d.End(), node: d})
		}
	}
	slices.SortFunc(decls, func(a, b declaration) int { return int(a.pos - b.pos) })
	return decls
}

// useGraph is, for each of decls, the other declarations of pkg whose
// objects it uses or that assign a package-level variable it declares, and
// an object of the reviews log or of a package reaching names that it uses,
// if any.
func useGraph(decls []declaration, info *types.Info, pkg *types.Package, reaching map[string]bool) ([][]int, []string) {
	declOf := func(pos token.Pos) int {
		return slices.IndexFunc(decls, func(d declaration) bool { return d.pos <= pos && pos < d.end })
	}
	edges := make([][]int, len(decls))
	logUse := make([]string, len(decls))
	for i, d := range decls {
		ast.Inspect(d.node, func(n ast.Node) bool {
			for _, v := range assignedVars(n, info, pkg) {
				if j := declOf(v.Pos()); j >= 0 && j != i {
					edges[j] = append(edges[j], i)
				}
			}
			obj := usedObject(n, info)
			switch {
			case obj == nil:
			case isReviewsLog(obj.Pkg().Path()) || reaching[obj.Pkg().Path()]:
				logUse[i] = obj.Pkg().Path() + "." + obj.Name()
			case obj.Pkg() == pkg:
				if j := declOf(obj.Pos()); j >= 0 && j != i {
					edges[i] = append(edges[i], j)
				}
			}
			return true
		})
	}
	return edges, logUse
}

// usedObject is the object of a package that n, when it is an identifier,
// uses, and nil for none.
func usedObject(n ast.Node, info *types.Info) types.Object {
	id, ok := n.(*ast.Ident)
	if !ok || info.Uses[id] == nil || info.Uses[id].Pkg() == nil {
		return nil
	}
	return info.Uses[id]
}

// assignedVars is every package-level variable of pkg that n may change: one
// an assignment stores into, one whose address it takes, which may be stored
// through anywhere, and one it calls a method or a function field on.
func assignedVars(n ast.Node, info *types.Info, pkg *types.Package) []*types.Var {
	var exprs []ast.Expr
	switch x := n.(type) {
	case *ast.AssignStmt:
		exprs = x.Lhs
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			exprs = []ast.Expr{x.X}
		}
	case *ast.CallExpr:
		if sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr); ok {
			exprs = []ast.Expr{sel.X}
		}
	}
	var vars []*types.Var
	for _, e := range exprs {
		if v := packageVar(e, info, pkg); v != nil {
			vars = append(vars, v)
		}
	}
	return vars
}

// packageVar is the package-level variable of pkg that the assigned
// expression e stores into, through any selector, index or dereference, and
// nil for none.
func packageVar(e ast.Expr, info *types.Info, pkg *types.Package) *types.Var {
	for {
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
		case *ast.SelectorExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.Ident:
			v, ok := info.Uses[x].(*types.Var)
			if !ok || v.Pkg() != pkg || v.Parent() != pkg.Scope() {
				return nil
			}
			return v
		default:
			return nil
		}
	}
}

func reachPath(fset *token.FileSet, decls []declaration, from []int, i int, use string) string {
	var hops []string
	for ; i >= 0; i = from[i] {
		hops = append([]string{fset.Position(decls[i].pos).String()}, hops...)
	}
	if use != "" {
		hops = append(hops, use)
	}
	return strings.Join(hops, " -> ")
}

// TestNoReachRootUsesTheReviewCode type-checks this command as this
// platform builds it and refuses any code of react, the stop lists,
// approvals, pause, routes, runs or supervise that uses, through any chain
// of the command's own declarations, a declaration of a review file or the
// reviews log.
func TestNoReachRootUsesTheReviewCode(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", "{{join .GoFiles \"\\n\"}}", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	srcs := map[string]string{}
	for _, name := range strings.Fields(string(out)) {
		raw, err := os.ReadFile(name) //nolint:gosec // G304: a file of this package the go command named
		if err != nil {
			t.Fatal(err)
		}
		srcs[name] = string(raw)
	}
	for _, name := range reviewReaders {
		if _, ok := srcs[name]; !ok {
			t.Fatalf("%s is not a file of this command; the review files named are stale", name)
		}
	}
	if missing := rootsWithoutAFile(slices.Collect(maps.Keys(srcs))); len(missing) > 0 {
		t.Fatalf("no file of this command starts with the reach root prefix(es) %q; nothing of them would be examined", missing)
	}
	fset, files, info, pkg, err := checkMain(exportData(t), srcs)
	if err != nil {
		t.Fatalf("type-checking this command: %v", err)
	}
	for _, path := range reviewReach(fset, files, info, pkg, reachingPackages(t)) {
		t.Errorf("a reach root reaches the review code: %s", path)
	}
}

// TestTheReachCheckFollowsUsesNotImports plants a react file that imports
// nothing of the reviews log and calls a helper that calls into the history
// file, one helper of which uses the reviews log and one nothing; the check
// finds either path, and none once the chain is cut.
func TestTheReachCheckFollowsUsesNotImports(t *testing.T) {
	export := exportData(t)
	history := "package main\n\nimport \"" + brand.ModulePath + "/internal/reviewlog\"\n\nfunc historyKind() string { return reviewlog.LogKind }\n" +
		"\nfunc historyLabel() string { return \"history\" }\n"
	for name, c := range map[string]struct {
		shared string
		want   bool
	}{
		"a chain through a shared helper": {"package main\n\nfunc shared() string { return historyKind() }\n", true},
		"a helper of a review file":       {"package main\n\nfunc shared() string { return historyLabel() }\n", true},
		"no chain":                        {"package main\n\nfunc shared() string { return \"shared\" }\n", false},
	} {
		srcs := map[string]string{
			"findings_history.go": history,
			"util.go":             c.shared,
			"react.go":            "package main\n\nfunc reactLabel() string { return shared() }\n",
			"main.go":             "package main\n\nfunc main() { _, _ = historyKind(), historyLabel() }\n",
		}
		fset, files, info, pkg, err := checkMain(export, srcs)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		found := reviewReach(fset, files, info, pkg, nil)
		if c.want && (len(found) != 1 || !strings.HasPrefix(found[0], "react.go:3:1 -> util.go:3:1 -> findings_history.go:")) {
			t.Errorf("%s: found %q, want the path from react.go through util.go into findings_history.go", name, found)
		}
		if !c.want && len(found) != 0 {
			t.Errorf("%s: found %q, want none", name, found)
		}
	}
}

// TestTheReachCheckFollowsAnAssignmentFromAReviewFile plants a function
// variable declared in a neutral file, which an init of the history file
// sets to a helper of the reviews log, and a react file that calls it; the
// check finds the path through the assignment, and none without it.
func TestTheReachCheckFollowsAnAssignmentFromAReviewFile(t *testing.T) {
	export := exportData(t)
	for name, c := range map[string]struct {
		init string
		want bool
	}{
		"an init of the history file sets the variable": {"func init() { hook = historyKind }\n", true},
		"nothing sets the variable":                     {"", false},
	} {
		srcs := map[string]string{
			"findings_history.go": "package main\n\nimport \"" + brand.ModulePath + "/internal/reviewlog\"\n\nfunc historyKind() string { return reviewlog.LogKind }\n\n" + c.init,
			"util.go":             "package main\n\nvar hook func() string\n",
			"react.go":            "package main\n\nfunc reactLabel() string { return hook() }\n",
			"main.go":             "package main\n\nfunc main() { _ = historyKind() }\n",
		}
		fset, files, info, pkg, err := checkMain(export, srcs)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		found := reviewReach(fset, files, info, pkg, nil)
		if c.want && (len(found) != 1 || !strings.HasPrefix(found[0], "react.go:3:1 -> util.go:3:1 -> findings_history.go:7:1")) {
			t.Errorf("%s: found %q, want the path from react.go through the variable into the init of findings_history.go", name, found)
		}
		if !c.want && len(found) != 0 {
			t.Errorf("%s: found %q, want none", name, found)
		}
	}
}

// TestTheReachCheckFollowsAUseOfAPackageThatReachesTheReviewsLog plants a
// react file that uses a package of this module, which the case says
// reaches the reviews log; the check finds the use, and none when the
// package reaches nothing.
func TestTheReachCheckFollowsAUseOfAPackageThatReachesTheReviewsLog(t *testing.T) {
	export := exportData(t)
	srcs := map[string]string{
		"react.go": "package main\n\nimport \"" + brand.ModulePath + "/internal/brand\"\n\nfunc reactLabel() string { return brand.CLI }\n",
		"main.go":  "package main\n\nfunc main() { _ = reactLabel() }\n",
	}
	fset, files, info, pkg, err := checkMain(export, srcs)
	if err != nil {
		t.Fatal(err)
	}
	found := reviewReach(fset, files, info, pkg, map[string]bool{brand.ModulePath + "/internal/brand": true})
	if len(found) != 1 || found[0] != "react.go:5:1 -> "+brand.ModulePath+"/internal/brand.CLI" {
		t.Errorf("a use of a package that reaches the reviews log: found %q, want the path from react.go to its use", found)
	}
	if found := reviewReach(fset, files, info, pkg, map[string]bool{}); len(found) != 0 {
		t.Errorf("a use of a package that reaches nothing: found %q, want none", found)
	}
}
