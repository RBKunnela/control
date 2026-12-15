package formatcompat

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// format is how the tree reads one row's format back.
type format struct {
	// read reads the fixture at path as the format's own reader does, and
	// returns its refusal.
	read func(path string) error
	// names holds, for a refusal case whose error does not quote what it
	// refuses, the sentinel the reader wraps for that refusal alone.
	names map[string]error
	// member is the member that carries the version or kind, which a major,
	// version or kind refusal may name instead of the value.
	member string
	// noTwin and nameless hold, per refusal case, why no twin of a read-
	// fixture can be built, and why the reader's refusal names nothing.
	noTwin, nameless map[string]string
	// readIn is the test file that reads the fixtures, where the reader
	// lives in a package no other package imports.
	readIn string
	// writeOnly says why nothing in the tree reads the format back.
	writeOnly string
	// gap says why the format has no fixtures yet, and gapRead is the Read
	// cell the gap was stated for: a row that reads anything else needs its
	// fixtures.
	gap, gapRead string
}

func (f format) reader() Reader {
	return Reader{Read: f.read, Sentinels: f.names, Member: f.member, NoTwin: f.noTwin, Nameless: f.nameless}
}

// registry is every format's reader, keyed by its row's name.
func registry(t *testing.T) map[string]format {
	t.Helper()
	all := map[string]format{}
	for _, part := range []map[string]format{
		policyFormats(), trailFormats(), authorityFormats(), runFormats(),
		observeFormats(), supervisionFormats(), reactionFormats(), unversionedFormats(),
	} {
		for name, f := range part {
			if _, twice := all[name]; twice {
				t.Fatalf("the registry names %q twice", name)
			}
			all[name] = f
		}
	}
	return all
}

// Every row of the page has a reader and the fixtures its Read cell asks for.
func TestEveryFormatRowHasFixtures(t *testing.T) {
	root := repoRoot(t)
	reg := registry(t)
	for _, p := range coverageProblems(readPage(t, root), reg, root) {
		t.Error(p)
	}
	for _, name := range slices.Sorted(maps.Keys(reg)) {
		if g := reg[name].gap; g != "" {
			t.Logf("no fixtures for %s: %s", name, g)
		}
	}
}

// Every read- fixture is read and every refuse- fixture refused, by an error
// that names what it refuses, as Run judges it.
func TestFixturesReadAndRefuse(t *testing.T) {
	root := repoRoot(t)
	reg := registry(t)
	formats := 0
	for _, r := range readPage(t, root) {
		f, ok := reg[r.name]
		if !ok || f.read == nil {
			continue
		}
		formats++
		t.Run(slug(r.name), func(t *testing.T) {
			for _, p := range runProblems(f, filepath.Join(root, fixturesDir, slug(r.name))) {
				t.Error(p)
			}
		})
	}
	if formats == 0 {
		t.Fatal("no format's fixtures ran")
	}
	for _, name := range slices.Sorted(maps.Keys(reg)) {
		for c, why := range reg[name].nameless {
			t.Logf("%s: a %s refusal names nothing of what it refuses: %s", name, c, why)
		}
	}
}

// runProblems runs every fixture of dir with f, and requires each entry to
// have run.
func runProblems(f format, dir string) []string {
	problems, ran := Run(dir, f.reader())
	entries, err := os.ReadDir(dir)
	switch {
	case err != nil:
		problems = append(problems, err.Error())
	case ran != len(entries) || ran == 0:
		problems = append(problems, fmt.Sprintf("%s: %d of %d entries ran", dir, ran, len(entries)))
	}
	return problems
}

// coverageProblems holds the page's rows, the registry and the fixture tree
// under root to each other.
func coverageProblems(rows []formatRow, reg map[string]format, root string) []string {
	var problems []string
	onPage := map[string]bool{}
	for _, r := range rows {
		at := fmt.Sprintf("%s:%d: %s", versionsDoc, r.line, r.name)
		onPage[r.name] = true
		f, ok := reg[r.name]
		if !ok {
			problems = append(problems, at+": the registry has no reader for it")
			continue
		}
		plan := planOf(r)
		if (plan.class == classWriteOnly) != (f.writeOnly != "") {
			problems = append(problems, fmt.Sprintf("%s: read %q, and the registry says write-only %q", at, r.read, f.writeOnly))
			continue
		}
		if plan.class == classWriteOnly {
			if r.stability == "`stable`" {
				problems = append(problems, fmt.Sprintf("%s: stable, and nothing reads it, so it has no fixtures", at))
			}
			continue
		}
		if f.gap != "" {
			if r.stability == "`stable`" {
				problems = append(problems, fmt.Sprintf("%s: stable, and its gap %q leaves it without fixtures", at, f.gap))
			}
			if r.read != f.gapRead {
				problems = append(problems, fmt.Sprintf("%s: read %s, and its gap %q was stated for %s; add its fixtures", at, r.read, f.gap, f.gapRead))
			}
			continue
		}
		dir := filepath.Join(root, fixturesDir, slug(r.name))
		problems = append(problems, readerProblems(at, f, root, dir)...)
		problems = append(problems, dirProblems(at, plan, dir)...)
	}
	for _, name := range slices.Sorted(maps.Keys(reg)) {
		if !onPage[name] {
			problems = append(problems, fmt.Sprintf("the registry names %q, which %s has no row for", name, versionsDoc))
		}
	}
	return append(problems, strayProblems(rows, reg, root)...)
}

// strayProblems refuses an entry of the fixture tree that no row's fixtures
// are: a directory nothing would run.
func strayProblems(rows []formatRow, reg map[string]format, root string) []string {
	run := map[string]bool{fixturesReadme: true}
	for _, r := range rows {
		if f := reg[r.name]; f.writeOnly == "" && f.gap == "" {
			run[slug(r.name)] = true
		}
	}
	entries, err := os.ReadDir(filepath.Join(root, fixturesDir))
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", fixturesDir, err)}
	}
	var problems []string
	for _, e := range entries {
		if !run[e.Name()] {
			problems = append(problems, fmt.Sprintf("%s/%s is the fixtures of no row that has a reader", fixturesDir, e.Name()))
		}
	}
	return problems
}

// readerProblems requires a reader, or a test file elsewhere that reads the
// format's fixture directory.
func readerProblems(at string, f format, root, dir string) []string {
	switch {
	case f.read != nil && f.readIn != "":
		return []string{at + ": the registry names a reader and a test elsewhere"}
	case f.read != nil:
		return nil
	case f.readIn == "":
		return []string{at + ": the registry names no reader"}
	}
	src, err := os.ReadFile(filepath.Join(root, f.readIn)) //nolint:gosec // G304: a test file the registry names
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", at, err)}
	}
	rel, err := filepath.Rel(root, dir)
	if err != nil || !strings.Contains(string(src), `"`+filepath.ToSlash(rel)+`"`) {
		return []string{fmt.Sprintf("%s: %s does not read %s", at, f.readIn, filepath.ToSlash(rel))}
	}
	return nil
}

// dirProblems holds a fixture directory to the plan its row's Read cell
// gives.
func dirProblems(at string, plan readPlan, dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []string{fmt.Sprintf("%s: no fixtures: %v", at, err)}
	}
	var problems []string
	read, refused := map[string]bool{}, map[string]bool{}
	for _, e := range entries {
		fx, ok := parseFixture(e.Name(), e.IsDir())
		switch {
		case !ok:
			problems = append(problems, fmt.Sprintf("%s: %s is not a fixture name", at, e.Name()))
		case fx.read:
			for _, tok := range fx.tokens {
				if !plan.allows(tok) {
					problems = append(problems, fmt.Sprintf("%s: %s reads %q, which the Read cell does not name", at, e.Name(), tok))
				}
				read[tok] = true
			}
		default:
			refused[fx.refusal] = true
		}
	}
	for _, w := range plan.want {
		if !read[w] {
			problems = append(problems, fmt.Sprintf("%s: no read fixture of %q", at, w))
		}
	}
	need := requiredRefusal(plan.class)
	if !slices.ContainsFunc(need, func(c string) bool { return refused[c] }) {
		problems = append(problems, fmt.Sprintf("%s: no refuse- fixture of a case in %v", at, need))
	}
	return problems
}
