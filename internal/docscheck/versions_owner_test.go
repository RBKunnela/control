package docscheck

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/guardana/control/internal/brand"
)

const (
	// unversionedCell is how the Written and Read cells spell a format that
	// carries no version.
	unversionedCell = "unversioned"
	// versionsAfterTable opens the paragraph that follows the table.
	versionsAfterTable = "The configuration file and a `policy test` case"
)

// versionMarkers are string constants a reader matches whole, such as
// "notify-state 1\n": the number before the newline is the format's version.
var versionMarkers = []string{
	"internal/notify/state.go#markerBody",
	"internal/notify/state.go#heldMarkerBody",
}

var markerRE = regexp.MustCompile(`^[a-z][a-z-]* ([0-9]+)\n$`)

// versionFacts is what the tree holds that the page is judged against: the
// versions the scan and the markers give, every function the tree declares
// outside tests, the status ids an Owner cell may name and the label
// docs/status.md gives each.
type versionFacts struct {
	found  map[string]string
	funcs  map[string]bool
	ids    []string
	labels map[string]string
}

func versionFactsOf(t *testing.T) versionFacts {
	t.Helper()
	found, funcs := versionSources(t)
	maps.Copy(found, markerVersions(t))
	ids := pinnedStatusIDs(readLines(t, repoFS(t), statusIDs))
	if len(ids) == 0 {
		t.Fatalf("%s pins no status id", statusIDs)
	}
	rows, problems := statusRows(readLines(t, repoFS(t), "docs/status.md"))
	if len(problems) != 0 {
		t.Fatalf("docs/status.md: %v", problems)
	}
	labels := map[string]string{}
	for id, r := range rows {
		labels[id] = r.label
	}
	return versionFacts{found: found, funcs: funcs, ids: ids, labels: labels}
}

// markerVersions reads each marker from the file that declares it. A marker
// the file no longer declares is left out, and one no longer of the marker's
// form keeps its whole value, which no row spells.
func markerVersions(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, at := range versionMarkers {
		file, name, _ := strings.Cut(at, "#")
		src, err := fs.ReadFile(repoFS(t), file)
		if err != nil {
			t.Fatalf("reading %s: %v", file, err)
		}
		f, err := parser.ParseFile(token.NewFileSet(), file, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parsing %s: %v", file, err)
		}
		if v, ok := stringConst(f, name); ok {
			out[at] = markerVersion(v)
		}
	}
	return out
}

func markerVersion(v string) string {
	if m := markerRE.FindStringSubmatch(v); m != nil {
		return m[1]
	}
	return v
}

func stringConst(f *ast.File, name string) (string, bool) {
	for _, decl := range f.Decls {
		d, ok := decl.(*ast.GenDecl)
		if !ok || d.Tok != token.CONST {
			continue
		}
		for _, spec := range d.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, n := range vs.Names {
				if n.Name == name && i < len(vs.Values) {
					return stringLiteral(vs.Values[i])
				}
			}
		}
	}
	return "", false
}

// pinnedStatusIDs is every id of the pinned list: one per line, blank lines
// and lines starting with # ignored.
func pinnedStatusIDs(lines []string) []string {
	var ids []string
	for _, line := range lines {
		if id := strings.TrimSpace(line); id != "" && !strings.HasPrefix(id, "#") {
			ids = append(ids, id)
		}
	}
	return ids
}

// unversionedSpecs is every format the page lists as unversioned, with its
// owner and the functions that read or write it.
func unversionedSpecs() map[string]versionSpec {
	return map[string]versionSpec{
		"Configuration file": {owner: "mcp-gateway", code: []string{
			"internal/gatewayconfig/load.go#Load",
			"internal/gatewayconfig/yaml.go#parseYAML",
		}},
		"Policy test case": {owner: "policy-cli", stable: true, code: []string{
			"cmd/" + brand.CLI + "/testcase.go#readCaseExpecting",
		}},
		"Signed envelope": {owner: "policy-keys", stable: true, code: []string{
			"internal/policykey/statement.go#ParseEnvelope",
			"internal/policykey/statement.go#ParseStatement",
			"internal/policykey/statement.go#MarshalEnvelope",
		}},
		"Signed pause envelope": {owner: "mcp-gateway", code: []string{
			"internal/pause/envelope.go#parseEnvelope",
			"internal/pause/envelope.go#marshalEnvelope",
		}},
		"Signed run record envelope": {owner: "operator-runs", code: []string{
			"internal/runs/signed.go#decodeEnvelope",
			"internal/runs/signed.go#Admin.signRecord",
		}},
		"Checkpoint envelope": {owner: "trail-checkpoints", code: []string{
			"internal/checkpointfile/envelope.go#ParseEnvelope",
			"internal/checkpointfile/envelope.go#marshalEnvelope",
		}},
		"Private key file": {owner: "policy-keys", stable: true, code: []string{
			"internal/policykey/private.go#MarshalPrivate",
			"internal/policykey/private.go#ParsePrivate",
		}},
		"Public key line": {owner: "policy-keys", stable: true, code: []string{
			"internal/policykey/key.go#FormatPublic",
			"internal/policykey/key.go#ParsePublic",
		}},
		"Checkpoint key file": {owner: "trail-checkpoints", code: []string{
			"internal/checkpointkey/seed.go#FormatSeed",
			"internal/checkpointkey/seed.go#ParseSeed",
		}},
		"Evidence spool frames": {owner: "evidence-spool", code: []string{
			"internal/spool/frame.go#frame",
			"internal/spool/frame.go#readRecord",
		}},
	}
}

// ownerProblems holds a row's Owner cell to the one status id its spec pins,
// which the pinned list must hold, so a page edit alone moves no format; a
// stable format's owner must be labelled implemented.
func ownerProblems(row versionRow, spec versionSpec, ids []string, labels map[string]string) []string {
	at := fmt.Sprintf("%s:%d: %s", versionsDoc, row.line, row.key)
	switch {
	case row.owner == "":
		return []string{fmt.Sprintf("%s: no owner; the Owner cell is one status id in backticks", at)}
	case row.owner != spec.owner:
		return []string{fmt.Sprintf("%s: owner %q, and versionSpecs pins %q", at, row.owner, spec.owner)}
	case !slices.Contains(ids, row.owner):
		return []string{fmt.Sprintf("%s: owner %q is not a status id pinned in %s", at, row.owner, statusIDs)}
	case row.stability == versionsStable && labels[row.owner] != "implemented":
		return []string{fmt.Sprintf("%s: stable, and its owner %q is labelled %q in docs/status.md, not implemented", at, row.owner, labels[row.owner])}
	}
	return nil
}

// unversionedProblems judges a row that spells unversioned, or whose spec
// names code: both cells say so, the code holds no version of it, and each
// function named is still declared.
func unversionedProblems(at string, row versionRow, spec versionSpec, funcs map[string]bool) []string {
	switch {
	case row.halfSpelt:
		return []string{fmt.Sprintf("%s: written %q and read %q; an unversioned format spells both %s", at, row.rawWritten, row.rawRead, unversionedCell)}
	case !row.unversioned:
		return []string{fmt.Sprintf("%s: the row spells versions, and versionSpecs names it unversioned", at)}
	case len(spec.cites) > 0 || spec.refuses != nil:
		return []string{fmt.Sprintf("%s: spelt unversioned, and the code holds its versions", at)}
	case len(spec.code) == 0:
		return []string{fmt.Sprintf("%s: unversioned, and versionSpecs names no function that reads or writes it", at)}
	}
	var problems []string
	for _, c := range spec.code {
		if !funcs[c] {
			problems = append(problems, fmt.Sprintf("%s: %s is no longer in the code", at, c))
		}
	}
	return problems
}

// fileFuncs names each function a file declares as "<file>#<func>", and each
// method as "<file>#<type>.<method>".
func fileFuncs(file string, f *ast.File) []string {
	var out []string
	for _, decl := range f.Decls {
		d, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		name := d.Name.Name
		if d.Recv != nil && len(d.Recv.List) == 1 {
			name = receiverName(d.Recv.List[0].Type) + "." + name
		}
		out = append(out, file+"#"+name)
	}
	return out
}

func receiverName(e ast.Expr) string {
	switch r := e.(type) {
	case *ast.StarExpr:
		return receiverName(r.X)
	case *ast.IndexExpr:
		return receiverName(r.X)
	case *ast.IndexListExpr:
		return receiverName(r.X)
	case *ast.Ident:
		return r.Name
	}
	return "?"
}
