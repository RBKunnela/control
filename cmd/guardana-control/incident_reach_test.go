package main

import (
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/internal/brand"
)

// incidentReaders are the files of this command that may import the
// incident package: the export and the reading of its inputs. A package
// grants nothing, so no file of react, the stop lists, approvals, reviews,
// pause or a plane reads it.
var incidentReaders = []string{"incident.go", "incident_inputs.go"}

// TestOnlyTheIncidentExportImportsTheIncidentPackage parses every non-test
// file of this command and refuses an import of the incident package
// outside incidentReaders.
func TestOnlyTheIncidentExportImportsTheIncidentPackage(t *testing.T) {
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
			if path != brand.ModulePath+"/internal/incident" {
				continue
			}
			importers++
			if !slices.Contains(incidentReaders, name) {
				t.Errorf("%s imports %s; only the incident export reads it", name, path)
			}
		}
	}
	if importers == 0 {
		t.Fatal("no file imports the incident package; the check examined nothing")
	}
}

// TestNoPlaneReactionApprovalOrReviewCodeReachesTheIncidentPackage: neither
// the plane, a reaction, the stop list, the approvals, the operators'
// authority, the pauses nor the reviews log reach the incident package, on
// any of the three platforms.
func TestNoPlaneReactionApprovalOrReviewCodeReachesTheIncidentPackage(t *testing.T) {
	pkgs := []string{"internal/reaction/...", "internal/approvals/...", "internal/operators/...", "internal/gateway/...",
		"internal/pause/...", "internal/reviewlog/...", "internal/supervise/...", "cmd/" + brand.Gateway}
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
		if !slices.Contains(deps, brand.ModulePath+"/internal/reaction/stoplist") || !slices.Contains(deps, brand.ModulePath+"/internal/reviewlog") {
			t.Fatalf("GOOS=%s: go list -deps reached %d package(s) and not the stop list and the reviews log; nothing was examined", goos, len(deps))
		}
		for _, dep := range deps {
			if dep == brand.ModulePath+"/internal/incident" || strings.HasPrefix(dep, brand.ModulePath+"/internal/incident/") {
				t.Errorf("GOOS=%s: %s is reached", goos, dep)
			}
		}
	}
}
