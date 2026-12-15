// The promotion checklist: every implemented row of docs/status.md names, in
// a fixed grammar, the tests that show it refuses what it must, holds its
// bounds and fails closed, the formats it owns, its pages, its qualification
// and its limits. This check proves the evidence exists and can run in the
// gate; whether a test asserts what its item claims is the reviewer's.
package docscheck

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/guardana/control/internal/testreport"
)

// projectGroup is the one group whose rows may give any test item as n/a.
const projectGroup = "Project"

// noBoundReason is the one n/a a bounds item outside the Project group may
// give: the component declares no bound, which a reviewer judges.
var noBoundReason = regexp.MustCompile(`^(the|its) [a-z][a-z -]* states no bound$`)

// platformTags are the build constraint names that only pick a platform:
// every GOOS and GOARCH the go command knows, and unix.
var platformTags = strings.Fields(`aix android darwin dragonfly freebsd hurd illumos ios js linux nacl
	netbsd openbsd plan9 solaris wasip1 windows zos unix
	386 amd64 amd64p32 arm armbe arm64 arm64be loong64 mips mipsle mips64 mips64le mips64p32
	mips64p32le ppc ppc64 ppc64le riscv riscv64 s390 s390x sparc sparc64 wasm`)

// evidenceInput is what the check reads: the tree, the status page, its
// rows, the format versions page, the expected skips and the root module's
// path.
type evidenceInput struct {
	fsys     fs.FS
	status   []string
	rows     []componentRow
	versions []string
	skips    testreport.ExpectedSkips
	module   string
}

// evidenceProblems judges every promotion checklist of the status page: one
// per implemented row, none in a planned row, and the evidence each names.
func evidenceProblems(in evidenceInput) []string {
	blocks, problems := testreport.ParseChecklists(in.status)
	byRow := map[string][]testreport.Checklist{}
	for _, b := range blocks {
		byRow[b.Row] = append(byRow[b.Row], b)
	}
	formats := readFormatTables(in.versions)
	implemented := 0
	for _, r := range in.rows {
		n := len(byRow[r.id])
		switch {
		case r.label == "implemented" && n == 0:
			problems = append(problems, fmt.Sprintf("%q is implemented and carries no promotion checklist", r.id))
		case r.label == "planned" && n > 0:
			problems = append(problems, fmt.Sprintf("%q is planned and carries a promotion checklist", r.id))
		case n > 1:
			problems = append(problems, fmt.Sprintf("%q carries %d promotion checklists", r.id, n))
		case n == 1:
			problems = append(problems, in.blockProblems(r, byRow[r.id][0], formats)...)
		}
		if r.label == "implemented" {
			implemented++
		}
		delete(byRow, r.id)
	}
	for _, row := range sortedKeys(byRow) {
		problems = append(problems, fmt.Sprintf("line %d: the promotion checklist under %q sits in no row's details", byRow[row][0].Line, row))
	}
	if implemented == 0 {
		problems = append(problems, "no implemented row read")
	}
	return problems
}

// blockProblems judges one row's block against the tree.
func (in evidenceInput) blockProblems(r componentRow, b testreport.Checklist, formats formatTable) []string {
	var problems []string
	add := func(item testreport.ChecklistItem, format string, a ...any) {
		problems = append(problems, fmt.Sprintf("line %d: %q %s: ", item.Line, r.id, item.Name)+fmt.Sprintf(format, a...))
	}
	in.testItemProblems(r, b, add)
	for _, f := range b.Item(testreport.ItemFormats).Values {
		for _, p := range formats.problems(f) {
			add(b.Item(testreport.ItemFormats), "%s", p)
		}
	}
	for _, target := range b.Item(testreport.ItemDocs).Values {
		if p := in.pageLinkProblem(target); p != "" {
			add(b.Item(testreport.ItemDocs), "%s %s", target, p)
		}
	}
	for _, q := range b.Item(testreport.ItemQualification).Values {
		if p := qualificationProblem(in.fsys, q); p != "" {
			add(b.Item(testreport.ItemQualification), "%s %s", q, p)
		}
	}
	for _, a := range b.Item(testreport.ItemLimits).Values {
		if p := in.limitsProblem(r.id, a); p != "" {
			add(b.Item(testreport.ItemLimits), "%s %s", a, p)
		}
	}
	return problems
}

// testItemProblems judges the block's test items: n/a in the Project group,
// or for bounds a component that states none, and each test named against
// the tree.
func (in evidenceInput) testItemProblems(r componentRow, b testreport.Checklist, add func(testreport.ChecklistItem, string, ...any)) {
	cited := in.citedPaths(r.id)
	for _, name := range testreport.TestItems {
		item := b.Item(name)
		switch {
		case item.NA == "" || r.group == projectGroup:
		case name == testreport.ItemBounds && !noBoundReason.MatchString(item.NA):
			add(item, "n/a outside the %s group has to read %q", projectGroup, noBoundReason.String())
		case name != testreport.ItemBounds:
			add(item, "n/a is allowed only in the %s group", projectGroup)
		}
		for _, t := range item.Tests {
			for _, p := range in.testProblems(cited, t) {
				add(item, "%s %s: %s", t.Dir, t.Name, p)
			}
		}
	}
}

// liveLines marks each line of the status page that is neither fenced code
// nor inside an HTML comment, as statusComponents reads the page.
func liveLines(lines []string) []bool {
	live := make([]bool, len(lines))
	fence, comment := "", false
	for i, raw := range lines {
		s := strings.TrimSpace(raw)
		switch {
		case fence != "":
			if strings.HasPrefix(s, fence) {
				fence = ""
			}
		case strings.HasPrefix(s, "```") || strings.HasPrefix(s, "~~~"):
			fence = s[:3]
		case comment || strings.HasPrefix(s, "<!--"):
			comment = !strings.Contains(s, "-->")
		default:
			live[i] = true
		}
	}
	return live
}

// citedPaths is every path a code span of the row's details names that the
// tree holds, outside its promotion checklist, fenced code and comments.
func (in evidenceInput) citedPaths(row string) []string {
	var cited []string
	for _, s := range detailsProse(in.status, row) {
		for _, m := range citedSpan.FindAllStringSubmatch(s, -1) {
			p := strings.TrimSuffix(m[1], "/")
			if fs.ValidPath(p) && p != "." && exists(in.fsys, p) {
				cited = append(cited, p)
			}
		}
	}
	return cited
}

// detailsProse is the trimmed lines of the row's section of the Details,
// before its promotion checklist, that are neither fenced code nor comment.
func detailsProse(status []string, row string) []string {
	var prose []string
	live := liveLines(status)
	section, inRow, inBlock := "", false, false
	for i, line := range status {
		s := strings.TrimSpace(line)
		switch {
		case !live[i]:
		case strings.HasPrefix(s, "#"):
			if strings.HasPrefix(s, "## ") {
				section = s
			}
			inRow, inBlock = section == "## Details" && s == "### "+row, false
		case s == testreport.ChecklistHeader:
			inBlock = true
		case inRow && !inBlock:
			prose = append(prose, s)
		}
	}
	return prose
}

// testProblems says why t is no evidence: its directory is missing, is one
// ./... leaves out or belongs to another module, holds no such test, the
// details cite neither the directory nor the test's own file, a tag or a
// platform of the gate leaves the file out, or the expected skips name it or
// a subtest of it.
func (in evidenceInput) testProblems(cited []string, t testreport.EvidenceTest) []string {
	if !isDir(in.fsys, t.Dir) {
		return []string{"the directory does not exist"}
	}
	problems := dirProblems(in.fsys, t.Dir)
	file, src := testDeclaration(in.fsys, t)
	if file == "" {
		return append(problems, fmt.Sprintf("no _test.go file of the directory declares func %s(t *testing.T)", t.Name))
	}
	if !slices.ContainsFunc(cited, func(c string) bool { return admits(in.fsys, c, t.Dir, file) }) {
		problems = append(problems, fmt.Sprintf("the details cite neither its directory nor %s (they cite %s)", file, strings.Join(cited, ", ")))
	}
	if tag := nonPlatformTag(src); tag != "" {
		problems = append(problems, fmt.Sprintf("%s builds only under the tag %q; only a platform may constrain evidence", file, tag))
	}
	if p := leftOutOn(in.fsys, file); p != "" {
		problems = append(problems, fmt.Sprintf("%s is left out of the build on %s, where make test runs", file, p))
	}
	pkg := in.module + "/" + t.Dir
	for skip := range in.skips {
		if skip.Package == pkg && (skip.Test == t.Name || strings.HasPrefix(skip.Test, t.Name+"/")) {
			problems = append(problems, fmt.Sprintf("scripts/expected-skips.txt names %s", skip.Test))
		}
	}
	return problems
}

// dirProblems says why the root module's ./... does not test dir: an
// element go leaves out, or a go.mod of another module on its way.
func dirProblems(fsys fs.FS, dir string) []string {
	var problems []string
	for _, elem := range strings.Split(dir, "/") {
		if elem == "testdata" || strings.HasPrefix(elem, "_") || strings.HasPrefix(elem, ".") {
			problems = append(problems, fmt.Sprintf("the directory is one ./... leaves out, by its element %q", elem))
		}
	}
	for d := dir; d != "."; d = path.Dir(d) {
		if isFile(fsys, path.Join(d, "go.mod")) {
			problems = append(problems, fmt.Sprintf("the directory belongs to the module in %s, not the root module", d))
		}
	}
	return problems
}

// admits reports whether the cited path c covers a test of dir declared in
// file: a cited file covers the tests it declares, a cited directory every
// test under it.
func admits(fsys fs.FS, c, dir, file string) bool {
	if isFile(fsys, c) {
		return c == file
	}
	return dir == c || strings.HasPrefix(dir, c+"/")
}

// testDeclaration finds the _test.go file of t's directory that declares
// t as a top-level func of one *testing.T parameter and no result.
func testDeclaration(fsys fs.FS, t testreport.EvidenceTest) (string, []byte) {
	files, err := fs.Glob(fsys, path.Join(t.Dir, "*_test.go"))
	if err != nil {
		return "", nil
	}
	for _, rel := range files {
		src, err := fs.ReadFile(fsys, rel)
		if err != nil {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), rel, src, parser.SkipObjectResolution)
		if err != nil {
			continue
		}
		if slices.ContainsFunc(f.Decls, func(d ast.Decl) bool { return isTestOfT(f, d, t.Name) }) {
			return rel, src
		}
	}
	return "", nil
}

func isTestOfT(f *ast.File, d ast.Decl, name string) bool {
	fn, ok := d.(*ast.FuncDecl)
	return ok && fn.Name.Name == name && isGoTest(fn, testingName(f))
}

// leftOutOn is the first platform of the gate whose build leaves the file
// at rel out, by its name or by its constraints, or "".
func leftOutOn(fsys fs.FS, rel string) string {
	for _, p := range gatePlatforms {
		ctx := build.Context{
			GOOS: p[0], GOARCH: p[1], Compiler: "gc", ReleaseTags: build.Default.ReleaseTags,
			JoinPath: path.Join,
			OpenFile: func(name string) (io.ReadCloser, error) { return fsys.Open(name) },
		}
		if ok, err := ctx.MatchFile(path.Dir(rel), path.Base(rel)); err != nil || !ok {
			return p[0] + "/" + p[1]
		}
	}
	return ""
}

// nonPlatformTag is the first build constraint name of src's header that
// does not pick a platform, or "" when there is none.
func nonPlatformTag(src []byte) string {
	for line := range strings.Lines(string(src)) {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "package ") {
			break
		}
		if !constraint.IsGoBuild(s) && !constraint.IsPlusBuild(s) {
			continue
		}
		expr, err := constraint.Parse(s)
		if err != nil {
			return s
		}
		found := ""
		expr.Eval(func(tag string) bool {
			if found == "" && !slices.Contains(platformTags, tag) {
				found = tag
			}
			return true
		})
		if found != "" {
			return found
		}
	}
	return ""
}

func exists(fsys fs.FS, rel string) bool {
	_, err := fs.Stat(fsys, rel)
	return err == nil
}

func isFile(fsys fs.FS, rel string) bool {
	info, err := fs.Stat(fsys, rel)
	return err == nil && info.Mode().IsRegular()
}

func isDir(fsys fs.FS, rel string) bool {
	info, err := fs.Stat(fsys, rel)
	return err == nil && info.IsDir()
}

// repoEvidenceInput reads the real tree's inputs; a page that does not
// parse stops the test, since its rows would judge nothing.
func repoEvidenceInput(t *testing.T) evidenceInput {
	t.Helper()
	fsys := repoFS(t)
	status := readLines(t, fsys, "docs/status.md")
	rows, problems := statusComponents(status, minComponentRows)
	if len(problems) > 0 {
		t.Fatalf("docs/status.md does not parse: %q", problems)
	}
	gomod, err := fs.ReadFile(fsys, "go.mod")
	if err != nil {
		t.Fatal(err)
	}
	module, err := testreport.ModulePath(gomod)
	if err != nil {
		t.Fatal(err)
	}
	list, err := fs.ReadFile(fsys, "scripts/expected-skips.txt")
	if err != nil {
		t.Fatal(err)
	}
	skips, err := testreport.ParseExpectedSkips(list)
	if err != nil {
		t.Fatal(err)
	}
	return evidenceInput{fsys, status, rows, readLines(t, fsys, "docs/reference/versions.md"), skips, module}
}

func TestImplementedRowsCarryTheirEvidence(t *testing.T) {
	in := repoEvidenceInput(t)
	blocks, _ := testreport.ParseChecklists(in.status)
	if len(testreport.EvidenceTests(blocks)) == 0 {
		t.Fatal("the promotion checklists name no test; the blocks were not read")
	}
	report(t, "docs/status.md", evidenceProblems(in))
}
