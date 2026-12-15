package docscheck

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/guardana/control/internal/testreport"
)

const fixtureModule = "example.com/fx"

func fixtureFile(text string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(text)} }

// evidenceTree is a tree every check of the promotion checklist accepts:
// tests of each shape the check tells apart, the pages and the
// qualification results the fixture page names.
var evidenceTree = fstest.MapFS{
	"go.mod":           fixtureFile("module " + fixtureModule + "\n"),
	"docs/guides/a.md": fixtureFile("# A\n\n## Part\n"),
	"README.md":        fixtureFile("# Readme\n"),
	"CONTRIBUTING.md":  fixtureFile("# Contributing\n"),
	"internal/a/a_test.go": fixtureFile("package a\n\nimport \"testing\"\n\n" +
		"func TestRefuses(t *testing.T)     {}\nfunc TestBound(t *testing.T)       {}\n" +
		"func TestFailsClosed(t *testing.T) {}\nfunc TestBenchLike(b *testing.B)   {}\n"),
	"internal/a/unix_test.go":    fixtureFile("//go:build unix && !windows\n\npackage a\n\nimport \"testing\"\n\nfunc TestOnUnix(t *testing.T) {}\n"),
	"internal/a/tagged_test.go":  fixtureFile("//go:build linux && integration\n\npackage a\n\nimport \"testing\"\n\nfunc TestTagged(t *testing.T) {}\n"),
	"internal/a/plus_test.go":    fixtureFile("// +build race\n\npackage a\n\nimport \"testing\"\n\nfunc TestPlusTagged(t *testing.T) {}\n"),
	"internal/a/a.go":            fixtureFile("package a\n\nimport \"testing\"\n\nfunc TestInProduction(t *testing.T) {}\n"),
	"internal/a/both_test.go":    fixtureFile("//go:build linux || darwin\n\npackage a\n\nimport \"testing\"\n\nfunc TestOnBoth(t *testing.T) {}\n"),
	"internal/a/lin_test.go":     fixtureFile("//go:build linux\n\npackage a\n\nimport \"testing\"\n\nfunc TestOnLinux(t *testing.T) {}\n"),
	"internal/a/mac_test.go":     fixtureFile("//go:build darwin\n\npackage a\n\nimport \"testing\"\n\nfunc TestOnDarwin(t *testing.T) {}\n"),
	"internal/a/a_linux_test.go": fixtureFile("package a\n\nimport \"testing\"\n\nfunc TestByItsName(t *testing.T) {}\n"),
	"internal/a/nested/go.mod":   fixtureFile("module example.com/nested\n"),
	"internal/a/nested/n_test.go": fixtureFile("package nested\n\nimport \"testing\"\n\n" +
		"func TestNested(t *testing.T) {}\n"),
	"internal/other/o_test.go":          fixtureFile("package other\n\nimport \"testing\"\n\nfunc TestElsewhere(t *testing.T) {}\n"),
	"internal/a/testdata/x/x_test.go":   fixtureFile("package x\n\nimport \"testing\"\n\nfunc TestLeftOut(t *testing.T) {}\n"),
	"internal/a/_hidden/h_test.go":      fixtureFile("package h\n\nimport \"testing\"\n\nfunc TestLeftOut(t *testing.T) {}\n"),
	"internal/a/.dot/d_test.go":         fixtureFile("package d\n\nimport \"testing\"\n\nfunc TestLeftOut(t *testing.T) {}\n"),
	"testdata/qualify/good.json":        fixtureFile(`{"cases_digest": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "tree": "0123456789abcdef0123456789abcdef01234567"}`),
	"testdata/qualify/nodigest.json":    fixtureFile(`{"tree": "0123456789abcdef0123456789abcdef01234567"}`),
	"testdata/qualify/notree.json":      fixtureFile(`{"cases_digest": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`),
	"testdata/qualify/shortdigest.json": fixtureFile(`{"cases_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef01234567", "tree": "0123456789abcdef0123456789abcdef01234567"}`),
	"testdata/qualify/uppertree.json":   fixtureFile(`{"cases_digest": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "tree": "0123456789ABCDEF0123456789ABCDEF01234567"}`),
	"testdata/qualify/text.txt":         fixtureFile("cases_digest tree\n"),
}

const evidencePage = `## Details

### row-a

` + "`internal/a/`" + ` holds it.

Promotion checklist:

- adversarial: ` + "`internal/a` `TestRefuses`; `internal/a` `TestOnUnix`; `internal/a` `TestOnBoth`" + `
- bounds: ` + "`internal/a` `TestBound`" + `
- fail-closed: ` + "`internal/a` `TestFailsClosed`" + `
- formats: Wire messages
- docs: [a](guides/a.md#part)
- qualification: ` + "`testdata/qualify/good.json`" + `
- limits: [the limits](#row-a)

### row-p

` + "`go.mod`" + `.

Promotion checklist:

- adversarial: n/a: a project row decides nothing
- bounds: n/a: a project row decides nothing
- fail-closed: n/a: a project row decides nothing
- formats: n/a: it owns no versioned format
- docs: [a](guides/a.md)
- qualification: n/a: no qualification run exists yet
- limits: none known

### row-e

` + "`internal/a/`" + ` holds it.

### row-x

Not built.`

const evidenceVersions = "| Format | Written | Read | Stability | Defined in |\n| --- | --- | --- | --- | --- |\n" +
	"| Wire messages (`v1`) | `1.0` | `1.x` | `stable` | [c](c.md) |\n"

const evidenceOwnedVersions = "| Format | Owner | Written | Read | Stability | Defined in |\n| --- | --- | --- | --- | --- | --- |\n" +
	"| Wire messages (`v1`) | `row-a` | `1.0` | `1.x` | `stable` | [c](c.md) |\n"

type evidenceFixture struct {
	files    fstest.MapFS
	page     string
	labels   map[string]string
	versions string
	skips    testreport.ExpectedSkips
}

func newEvidenceFixture() *evidenceFixture {
	return &evidenceFixture{
		files:    maps.Clone(evidenceTree),
		page:     evidencePage,
		labels:   map[string]string{"row-a": "implemented", "row-p": "implemented", "row-e": "experimental", "row-x": "planned"},
		versions: evidenceVersions,
		skips: testreport.ExpectedSkips{
			{Package: fixtureModule + "/internal/a", Test: "TestBoundless"}: "a name that only starts like an evidence test",
			{Package: fixtureModule + "/internal/other", Test: "TestBound"}: "the same name in another package",
		},
	}
}

func (f *evidenceFixture) problems() []string {
	groups := map[string]string{"row-p": projectGroup}
	var rows []componentRow
	for _, id := range []string{"row-a", "row-p", "row-e", "row-x"} {
		group := groups[id]
		if group == "" {
			group = "Decisions"
		}
		rows = append(rows, componentRow{group: group, id: id, label: f.labels[id]})
	}
	return evidenceProblems(evidenceInput{
		fsys: f.files, status: strings.Split(f.page, "\n"), rows: rows,
		versions: strings.Split(f.versions, "\n"), skips: f.skips, module: fixtureModule,
	})
}

func (f *evidenceFixture) replace(t *testing.T, old, repl string) {
	t.Helper()
	if !strings.Contains(f.page, old) {
		t.Fatalf("the fixture page holds no %q", old)
	}
	f.page = strings.Replace(f.page, old, repl, 1)
}

func TestEvidenceGateAcceptsCorrectEvidence(t *testing.T) {
	if p := newEvidenceFixture().problems(); len(p) > 0 {
		t.Fatalf("the correct fixture was refused: %q", p)
	}
	unbounded := newEvidenceFixture()
	unbounded.replace(t, "`internal/a` `TestBound`", "n/a: the component states no bound")
	if p := unbounded.problems(); len(p) > 0 {
		t.Fatalf("a bounds n/a that states no bound was refused: %q", p)
	}
	owned := newEvidenceFixture()
	owned.versions = evidenceOwnedVersions
	if p := owned.problems(); len(p) > 0 {
		t.Fatalf("the correct fixture with owners was refused: %q", p)
	}
	for name, edits := range map[string][][2]string{
		"a root page and a limit on another page": {{"[a](guides/a.md)", "[r](../README.md)"}, {"[the limits](#row-a)", "[the limits](guides/a.md#part)"}},
		"a commented heading before the block":    {{"holds it.\n\nPromotion checklist:", "holds it.\n\n<!--\n### stray\n-->\n<!-- ### row-p -->\nPromotion checklist:"}},
		"a cited file and a test it declares":     {{"`internal/a/` holds it.", "`internal/a/a_test.go` holds it."}, {"; `internal/a` `TestOnUnix`; `internal/a` `TestOnBoth`", ""}},
	} {
		f := newEvidenceFixture()
		for _, e := range edits {
			f.replace(t, e[0], e[1])
		}
		if p := f.problems(); len(p) > 0 {
			t.Errorf("%s was refused: %q", name, p)
		}
	}
}

func TestEvidenceGateRefusesWhatProvesNothing(t *testing.T) {
	bound := "`internal/a` `TestBound`"
	block := evidencePage[strings.Index(evidencePage, "Promotion checklist:"):strings.Index(evidencePage, "### row-p")]
	cases := []struct {
		name string
		edit func(*testing.T, *evidenceFixture)
		want string
	}{
		{"an implemented row without a checklist", func(_ *testing.T, f *evidenceFixture) { f.labels["row-e"] = "implemented" },
			`"row-e" is implemented and carries no promotion checklist`},
		{"a planned row with a checklist", func(_ *testing.T, f *evidenceFixture) { f.labels["row-a"] = "planned" },
			`"row-a" is planned and carries a promotion checklist`},
		{"two checklists in one row", func(t *testing.T, f *evidenceFixture) { f.replace(t, "### row-p", block+"### row-p") },
			`"row-a" carries 2 promotion checklists`},
		{"a checklist under no row", func(_ *testing.T, f *evidenceFixture) { f.page += "\n\n### stray\n\nProse.\n\n" + block },
			`under "stray" sits in no row's details`},
		{"no implemented row", func(_ *testing.T, f *evidenceFixture) {
			f.labels["row-a"], f.labels["row-p"] = "experimental", "experimental"
		},
			"no implemented row read"},
		{"an experimental row's checklist is judged too", func(t *testing.T, f *evidenceFixture) {
			f.replace(t, "### row-x", strings.Replace(block, bound, "`internal/a` `TestMissing`", 1)+"### row-x")
		}, `"row-e" bounds: internal/a TestMissing: no _test.go file of the directory declares func TestMissing(t *testing.T)`},
		{"a test that is not declared", edit(bound, "`internal/a` `TestMissing`"), "declares func TestMissing(t *testing.T)"},
		{"a test of *testing.B", edit(bound, "`internal/a` `TestBenchLike`"), "declares func TestBenchLike(t *testing.T)"},
		{"a test in a file go test does not compile as one", edit(bound, "`internal/a` `TestInProduction`"), "declares func TestInProduction(t *testing.T)"},
		{"a directory that does not exist", edit(bound, "`internal/gone` `TestBound`"), "internal/gone TestBound: the directory does not exist"},
		{"a directory the details do not cite", edit(bound, "`internal/other` `TestElsewhere`"), "the details cite neither its directory nor internal/other/o_test.go (they cite internal/a)"},
		{"a test outside the one file the details cite", edit("`internal/a/` holds it.", "`internal/a/a_test.go` holds it."),
			"internal/a TestOnUnix: the details cite neither its directory nor internal/a/unix_test.go"},
		{"a citation inside a comment", edit("`internal/a/` holds it.", "<!-- `internal/a/` holds it. -->"), "internal/a TestBound: the details cite neither"},
		{"a block inside a comment", func(t *testing.T, f *evidenceFixture) {
			f.labels["row-e"] = "implemented"
			f.replace(t, "### row-x", "<!--\n"+block+"-->\n\n### row-x")
		}, `"row-e" is implemented and carries no promotion checklist`},
		{"a block under a row's heading after the details", func(_ *testing.T, f *evidenceFixture) { f.page += "\n\n## After\n\n### row-a\n\n" + block },
			"a promotion checklist outside a row's details"},
		{"a citation under the row's heading after the details", func(t *testing.T, f *evidenceFixture) {
			f.replace(t, bound, "`internal/other` `TestElsewhere`")
			f.page += "\n\n## After\n\n### row-a\n\n`internal/other/` holds it.\n"
		}, "internal/other TestElsewhere: the details cite neither its directory nor internal/other/o_test.go (they cite internal/a)"},
		{"a directory under testdata", edit(bound, "`internal/a/testdata/x` `TestLeftOut`"), `the directory is one ./... leaves out, by its element "testdata"`},
		{"a directory starting with an underscore", edit(bound, "`internal/a/_hidden` `TestLeftOut`"), `by its element "_hidden"`},
		{"a directory starting with a dot", edit(bound, "`internal/a/.dot` `TestLeftOut`"), `by its element ".dot"`},
		{"a test of another module", edit(bound, "`internal/a/nested` `TestNested`"), "belongs to the module in internal/a/nested"},
		{"a test a tag leaves out", edit(bound, "`internal/a` `TestTagged`"), `builds only under the tag "integration"`},
		{"a test a +build tag leaves out", edit(bound, "`internal/a` `TestPlusTagged`"), `builds only under the tag "race"`},
		{"a test only Linux builds", edit(bound, "`internal/a` `TestOnLinux`"), "internal/a/lin_test.go is left out of the build on darwin/arm64"},
		{"a test only macOS builds", edit(bound, "`internal/a` `TestOnDarwin`"), "internal/a/mac_test.go is left out of the build on linux/amd64"},
		{"a test only Linux builds by its file name", edit(bound, "`internal/a` `TestByItsName`"), "internal/a/a_linux_test.go is left out of the build on darwin/arm64"},
		{"a test the expected skips name", skip("TestBound"), "scripts/expected-skips.txt names TestBound"},
		{"a subtest the expected skips name", skip("TestBound/on_darwin"), "scripts/expected-skips.txt names TestBound/on_darwin"},
		{"n/a outside the Project group", edit("- fail-closed: `internal/a` `TestFailsClosed`", "- fail-closed: n/a: this row fails closed nowhere"),
			`"row-a" fail-closed: n/a is allowed only in the Project group`},
		{"a bounds n/a outside the Project group that states a bound", edit(bound, "n/a: the component has no size limit"),
			`"row-a" bounds: n/a outside the Project group has to read`},
		{"a bounds n/a that only contains the phrase", edit(bound, "n/a: it never states no bound"),
			`"row-a" bounds: n/a outside the Project group has to read`},
		{"an adversarial n/a outside the Project group that states no bound",
			edit("- adversarial: `internal/a` `TestRefuses`; `internal/a` `TestOnUnix`; `internal/a` `TestOnBoth`", "- adversarial: n/a: the component states no bound"),
			`"row-a" adversarial: n/a is allowed only in the Project group`},
		{"an n/a reason of three words", edit("- formats: n/a: it owns no versioned format", "- formats: n/a: owns no format"),
			`row-p: formats: the n/a reason "owns no format" has fewer than 4 words`},
		{"a format the versions page lacks", edit("- formats: Wire messages", "- formats: Lost messages"),
			`"Lost messages" names no row of docs/reference/versions.md`},
		{"a format that is not stable", owners("`row-a`", "`experimental`"), "\"Wire messages\" is `experimental` in docs/reference/versions.md, not `stable`"},
		{"a format that is not stable before the Owner column", func(_ *testing.T, f *evidenceFixture) {
			f.versions = strings.Replace(evidenceVersions, "`stable`", "alpha", 1)
		}, "\"Wire messages\" is alpha in docs/reference/versions.md, not `stable`"},
		{"a docs link to no page", edit("[a](guides/a.md#part)", "[a](guides/gone.md)"), "guides/gone.md resolves to no page"},
		{"a docs link to a file that is no page", edit("[a](guides/a.md#part)", "[a](../go.mod)"), "../go.mod is not a page under docs/"},
		{"a docs link to a page outside docs", edit("[a](guides/a.md#part)", "[a](../CONTRIBUTING.md)"), "../CONTRIBUTING.md is not a page under docs/"},
		{"a docs link to no heading", edit("[a](guides/a.md#part)", "[a](guides/a.md#gone)"), "guides/a.md#gone names no heading of docs/guides/a.md"},
		{"a limits anchor of another row", edit("[the limits](#row-a)", "[the limits](#row-p)"), "#row-p is not this row's own section of docs/status.md"},
		{"a limits anchor on another page that names no heading", edit("[the limits](#row-a)", "[the limits](guides/a.md#gone)"),
			"guides/a.md#gone names no heading of docs/guides/a.md"},
		{"a qualification file that does not exist", qual("gone.json"), "testdata/qualify/gone.json does not exist"},
		{"a qualification file without a digest", qual("nodigest.json"), "testdata/qualify/nodigest.json names no cases_digest"},
		{"a qualification file without a tree", qual("notree.json"), "testdata/qualify/notree.json names no tree"},
		{"a qualification file that is not JSON", qual("text.txt"), "testdata/qualify/text.txt is not a JSON object"},
		{"a qualification digest that is not 64 hex digits", qual("shortdigest.json"), "shortdigest.json names no cases_digest of 64 lowercase hex digits"},
		{"a qualification tree in upper case", qual("uppertree.json"), "uppertree.json names no tree of 40 lowercase hex digits"},
		{"a checklist that does not read", edit("Promotion checklist:\n\n- adversarial", "Promotion checklist:\n- adversarial"),
			`row-a: the line after "Promotion checklist:" is not blank`},
		{"a limits anchor that names no heading", edit("[the limits](#row-a)", "[the limits](#row-gone)"), "#row-gone is not this row's own section"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newEvidenceFixture()
			tc.edit(t, f)
			problems := f.problems()
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.want) }) {
				t.Errorf("problems %q hold no %q", problems, tc.want)
			}
		})
	}
}

func edit(old, repl string) func(*testing.T, *evidenceFixture) {
	return func(t *testing.T, f *evidenceFixture) { f.replace(t, old, repl) }
}

func skip(test string) func(*testing.T, *evidenceFixture) {
	return func(_ *testing.T, f *evidenceFixture) {
		f.skips[testreport.Skip{Package: fixtureModule + "/internal/a", Test: test}] = "skipped"
	}
}

func owners(owner, stability string) func(*testing.T, *evidenceFixture) {
	return func(_ *testing.T, f *evidenceFixture) {
		f.versions = strings.NewReplacer("`row-a`", owner, "`stable`", stability).Replace(evidenceOwnedVersions)
	}
}

func qual(name string) func(*testing.T, *evidenceFixture) {
	return edit("`testdata/qualify/good.json`", "`testdata/qualify/"+name+"`")
}
