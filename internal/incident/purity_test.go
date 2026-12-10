package incident_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/internal/brand"
)

// allowedStdlib are the standard library packages this package's own files
// may import; none reads a file, the network, a process or the environment.
var allowedStdlib = []string{
	"bytes", "cmp", "crypto/sha256", "encoding/hex", "encoding/json", "errors", "fmt", "io",
	"slices", "strconv", "strings", "time", "unicode", "unicode/utf8",
}

// allowedModule are the packages of this module and its one outside module
// those files may import, each but those onlyNames holds read in whole.
var allowedModule = []string{
	brand.ModulePath + "/api/gen/go/guardana/control/v1", brand.ModulePath + "/api/gen/go/guardana/control/finding/v1alpha1",
	brand.ModulePath + "/internal/reviewlog/review", "google.golang.org/protobuf/types/known/timestamppb",
}

// onlyNames are, for an allowed package that also checks a signature or
// keeps state, the names this package may use of it.
var onlyNames = map[string][]string{
	brand.ModulePath + "/internal/reviewlog/review": {"Line", "Review", "Group", "Member", "By", "GroupFindings",
		"ByProcedure", "ByRule", "ByDetector", "ByRun", "ByResource", "AuthorityRoster"},
}

// impureNames read the clock, the zone database or standard input, start a
// timer, draw randomness, or write to or read from the terminal.
var impureNames = map[string][]string{
	"time": {"Now", "Since", "Until", "After", "AfterFunc", "Tick", "NewTicker", "NewTimer", "Sleep", "LoadLocation", "Local"},
	"fmt":  {"Print", "Println", "Printf", "Scan", "Scanln", "Scanf"},
	"google.golang.org/protobuf/types/known/timestamppb": {"Now"},
}

// impureMethods read the local zone, whatever value they are called on.
var impureMethods = []string{"Local", "Zone", "ZoneBounds", "IsDST"}

func impureReads(t *testing.T, name string, src []byte) []string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parsing %s: %v", name, err)
	}
	var problems []string
	imported := map[string]string{}
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			t.Fatalf("%s: import %s: %v", name, spec.Path.Value, err)
		}
		local := path[strings.LastIndex(path, "/")+1:]
		if spec.Name != nil {
			local = spec.Name.Name
		}
		switch {
		case !slices.Contains(allowedStdlib, path) && !slices.Contains(allowedModule, path):
			problems = append(problems, name+": imports "+path)
		case local == "." || local == "_":
			problems = append(problems, name+": imports "+path+" as "+local)
		default:
			imported[local] = path
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		if sel, ok := node.(*ast.SelectorExpr); ok {
			if what := impureSelector(imported, sel); what != "" {
				problems = append(problems, name+":"+strconv.Itoa(fset.Position(sel.Pos()).Line)+": "+what)
			}
		}
		return true
	})
	return problems
}

func impureSelector(imported map[string]string, sel *ast.SelectorExpr) string {
	if ident, isIdent := sel.X.(*ast.Ident); isIdent {
		if path, isImport := imported[ident.Name]; isImport {
			if slices.Contains(impureNames[path], sel.Sel.Name) {
				return "names " + path + "." + sel.Sel.Name
			}
			if only, held := onlyNames[path]; held && !slices.Contains(only, sel.Sel.Name) {
				return "names " + path + "." + sel.Sel.Name + ", which is not listed"
			}
			return ""
		}
	}
	if slices.Contains(impureMethods, sel.Sel.Name) {
		return "names the method " + sel.Sel.Name
	}
	return ""
}

// TestPackageReadsNoClockFileNetworkOrRandomness holds every non-test Go
// file of this package, whatever its build constraints, to the lists above.
func TestPackageReadsNoClockFileNetworkOrRandomness(t *testing.T) {
	pkg := os.DirFS(".")
	names, err := fs.Glob(pkg, "*.go")
	if err != nil {
		t.Fatal(err)
	}
	var read []string
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := fs.ReadFile(pkg, name)
		if err != nil {
			t.Fatal(err)
		}
		read = append(read, name)
		for _, problem := range impureReads(t, name, src) {
			t.Error(problem)
		}
	}
	for _, want := range []string{"format.go", "input.go", "scope.go", "build.go", "write.go", "read.go", "preset.go"} {
		if !slices.Contains(read, want) {
			t.Fatalf("read %v, which lacks %s", read, want)
		}
	}
}

// TestThePurityCheckRefusesWhatItLists is its negative control: a planted
// clock read, file import, unlisted name and zone method are each reported.
func TestThePurityCheckRefusesWhatItLists(t *testing.T) {
	for name, src := range map[string]string{
		"a clock read":      "package incident\nimport \"time\"\nvar _ = time.Now()\n",
		"a file import":     "package incident\nimport \"os\"\nvar _ = os.Args\n",
		"an unlisted name":  "package incident\nimport \"" + brand.ModulePath + "/internal/reviewlog/review\"\nvar _ = review.ParseLine\n",
		"a zone method":     "package incident\nimport \"time\"\nvar _ = time.Unix(0, 0).Local()\n",
		"a dot import":      "package incident\nimport . \"time\"\nvar _ = Second\n",
		"a terminal write":  "package incident\nimport \"fmt\"\nfunc f() { fmt.Println() }\n",
		"a timestamp clock": "package incident\nimport \"google.golang.org/protobuf/types/known/timestamppb\"\nvar _ = timestamppb.Now()\n",
	} {
		if problems := impureReads(t, "planted.go", []byte(src)); len(problems) == 0 {
			t.Errorf("%s was not reported", name)
		}
	}
}

// TestThePackageReachesNoLogPlaneOrReactionCode: neither a log, the
// supervisor, the plane, a reaction, a stop list, an approval nor the
// operators' authority is within its reach, on this platform or on Windows:
// the package reads what its caller read and changes nothing.
func TestThePackageReachesNoLogPlaneOrReactionCode(t *testing.T) {
	refused := []string{"/internal/supervise", "/internal/detector", "/internal/findinglog", "/internal/reviewlog", "/internal/segmentlog", "/internal/notify",
		"/internal/gateway", "/internal/reaction", "/internal/approvals", "/internal/operators", "/internal/observe", "/internal/ingest",
		"/internal/evidence", "/internal/checkpointlog", "/internal/coverage", "/internal/pause", "/internal/trailfile", "/adapters", "/cmd"}
	for _, goos := range []string{runtime.GOOS, "windows"} {
		cmd := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", ".")
		cmd.Env = append(os.Environ(), "GOOS="+goos)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("GOOS=%s go list -deps: %v", goos, err)
		}
		deps := strings.Fields(string(out))
		if !slices.Contains(deps, brand.ModulePath+"/internal/reviewlog/review") {
			t.Fatalf("GOOS=%s: go list -deps reached %d package(s) and not the review format; nothing was examined", goos, len(deps))
		}
		format := brand.ModulePath + "/internal/reviewlog/review"
		for _, dep := range deps {
			for _, tree := range refused {
				if dep != format && (dep == brand.ModulePath+tree || strings.HasPrefix(dep, brand.ModulePath+tree+"/")) {
					t.Errorf("GOOS=%s: this package reaches %s", goos, dep)
				}
			}
		}
	}
}
