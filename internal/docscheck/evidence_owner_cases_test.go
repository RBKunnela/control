package docscheck

import (
	"slices"
	"strings"
	"testing"

	"github.com/guardana/control/internal/testreport"
)

// ownership runs the reverse format check over the fixture.
func (f *evidenceFixture) ownership(t *testing.T) []string {
	t.Helper()
	blocks, problems := testreport.ParseChecklists(strings.Split(f.page, "\n"))
	if len(problems) > 0 {
		t.Fatalf("the fixture page does not read: %q", problems)
	}
	var rows []componentRow
	for _, id := range []string{"row-a", "row-p", "row-e", "row-x"} {
		rows = append(rows, componentRow{id: id, label: f.labels[id]})
	}
	return formatOwnerProblems(rows, blocks, readFormatTables(strings.Split(f.versions, "\n")))
}

const ownedRow = "| Policy document (`k`) | `%s` | `1.0` | `1.x` | `stable` | [c](c.md) |\n"

func TestOwnedFormatsAreTheNamedFormats(t *testing.T) {
	f := newEvidenceFixture()
	f.versions = evidenceOwnedVersions + strings.Replace(ownedRow, "%s", "row-e", 1)
	if p := f.ownership(t); len(p) > 0 {
		t.Fatalf("the correct fixture, an experimental row owning a format it does not name, was refused: %q", p)
	}
	f.versions = strings.Replace(evidenceOwnedVersions, "`row-a`", "`row-e`", 1)
	if p := f.ownership(t); len(p) > 0 {
		t.Fatalf("a row naming a format another row owns, which it reads or writes, was refused: %q", p)
	}
	if p := f.problems(); len(p) > 0 {
		t.Fatalf("the evidence gate refused a row naming a format another row owns: %q", p)
	}
	versions := func(v string) func(*evidenceFixture) { return func(f *evidenceFixture) { f.versions = v } }
	cases := []struct {
		name string
		edit func(*evidenceFixture)
		want string
	}{
		{"no Owner column", versions(evidenceVersions), "has no Owner column"},
		{"an owner that is no row", versions(strings.Replace(evidenceOwnedVersions, "`row-a`", "`row-z`", 1)),
			`"Wire messages" names the owner "row-z", which is no row of docs/status.md`},
		{"a format the row owns and does not name", versions(evidenceOwnedVersions + strings.Replace(ownedRow, "%s", "row-a", 1)),
			`"row-a" owns "Policy document" in docs/reference/versions.md, and its formats item (Wire messages) does not name it`},
		{"formats as n/a on a row that owns one", versions(evidenceOwnedVersions + strings.Replace(ownedRow, "%s", "row-p", 1)),
			`"row-p" owns "Policy document" in docs/reference/versions.md, and its formats item (n/a: it owns no versioned format) does not name it`},
		{"tables that disagree on the Owner column", versions(evidenceOwnedVersions + "\n" + strings.Replace(evidenceVersions, "Wire messages", "Other", 1)),
			"its Format tables disagree on an Owner column"},
		{"a format named twice", versions(evidenceOwnedVersions + strings.Replace(ownedRow, "Policy document", "Wire messages", 1)),
			`the format "Wire messages" is named twice`},
		{"no format table", versions("| Kind | Owner |\n| --- | --- |\n| x | `row-a` |\n"), "no table whose first column is Format"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newEvidenceFixture()
			f.versions = evidenceOwnedVersions
			tc.edit(f)
			problems := f.ownership(t)
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.want) }) {
				t.Errorf("problems %q hold no %q", problems, tc.want)
			}
		})
	}
}
