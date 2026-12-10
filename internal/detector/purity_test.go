package detector_test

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
	"bytes", "crypto/ed25519", "crypto/sha256", "encoding/binary", "encoding/hex", "encoding/json", "errors",
	"slices", "strconv", "time",
}

// allowedModule are the packages of this module and its one outside module
// those files may import, each but those onlyNames holds read in whole.
var allowedModule = []string{
	brand.ModulePath + "/api/gen/go/guardana/control/v1", brand.ModulePath + "/api/gen/go/guardana/control/finding/v1alpha1",
	brand.ModulePath + "/internal/canon", brand.ModulePath + "/internal/policy", brand.ModulePath + "/internal/policy/bundle",
	brand.ModulePath + "/internal/policy/strictjson", brand.ModulePath + "/internal/policykey",
	brand.ModulePath + "/internal/operators", brand.ModulePath + "/internal/trust",
	"google.golang.org/protobuf/encoding/protojson", "google.golang.org/protobuf/proto",
}

// onlyNames are, for an allowed package that also reads files, asks a roster
// or keeps time, the names this package may use of it.
var onlyNames = map[string][]string{
	brand.ModulePath + "/internal/policykey": {"FormatPublic", "KeyID", "ParseEnvelope", "ParsePublic", "SameKey"},
	brand.ModulePath + "/internal/operators": {"ActDetector", "AuthAuthenticated", "AuthRefused", "AuthUnavailable",
		"Authentication", "CauseUnknownKey", "DescriptorPayloadType", "Envelope", "KeyLookup", "PermPermitted", "PermUnavailable",
		"Permission"},
	brand.ModulePath + "/internal/trust": {"LevelAdmin", "StateKey", "StateUnknownKey"},
}

// impureNames read the clock, the zone database or standard input, start a
// timer, or draw randomness.
var impureNames = map[string][]string{
	"time":           {"Now", "Since", "Until", "After", "AfterFunc", "Tick", "NewTicker", "NewTimer", "Sleep", "LoadLocation", "Local"},
	"crypto/ed25519": {"GenerateKey"},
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
	for _, want := range []string{"descriptor.go", "batch.go", "id.go", "rank.go"} {
		if !slices.Contains(read, want) {
			t.Fatalf("read %v, which lacks %s", read, want)
		}
	}
}

// TestThePurityCheckRefusesWhatItLists is its negative control: a planted
// clock read, file import, unlisted name and zone method are each reported.
func TestThePurityCheckRefusesWhatItLists(t *testing.T) {
	for name, src := range map[string]string{
		"a clock read":     "package detector\nimport \"time\"\nvar _ = time.Now()\n",
		"a file import":    "package detector\nimport \"os\"\nvar _ = os.Args\n",
		"an unlisted name": "package detector\nimport \"" + brand.ModulePath + "/internal/policykey\"\nvar _, _ = policykey.ReadPrivate(\"k\")\n",
		"a zone method":    "package detector\nimport \"time\"\nvar _ = time.Unix(0, 0).Local()\n",
		"a dot import":     "package detector\nimport . \"time\"\nvar _ = Second\n",
	} {
		if problems := impureReads(t, "planted.go", []byte(src)); len(problems) == 0 {
			t.Errorf("%s was not reported", name)
		}
	}
}

// TestThePackageReachesNoSupervisionPlaneOrObservationCode: neither the
// supervisor, the logs nor what writes or reads plane evidence is within its
// reach, on this platform or on Windows.
func TestThePackageReachesNoSupervisionPlaneOrObservationCode(t *testing.T) {
	refused := []string{"/internal/supervise", "/internal/findinglog", "/internal/notify", "/internal/gateway",
		"/internal/observe", "/internal/observelog", "/internal/ingest", "/internal/evidence", "/adapters", "/cmd"}
	for _, goos := range []string{runtime.GOOS, "windows"} {
		cmd := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", ".")
		cmd.Env = append(os.Environ(), "GOOS="+goos)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("GOOS=%s go list -deps: %v", goos, err)
		}
		deps := strings.Fields(string(out))
		if !slices.Contains(deps, brand.ModulePath+"/internal/policy/bundle") {
			t.Fatalf("GOOS=%s: go list -deps reached %d package(s) and not internal/policy/bundle; nothing was examined", goos, len(deps))
		}
		for _, dep := range deps {
			for _, tree := range refused {
				if dep == brand.ModulePath+tree || strings.HasPrefix(dep, brand.ModulePath+tree+"/") {
					t.Errorf("GOOS=%s: this package reaches %s", goos, dep)
				}
			}
		}
	}
}
