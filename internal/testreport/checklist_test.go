package testreport_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/guardana/control/internal/testreport"
)

// goodItems are the seven items of a block every rule of the grammar takes.
var goodItems = []string{
	"- adversarial: `internal/a` `TestRefusesA`; `internal/a/b` `TestRefusesB`",
	"- bounds: `internal/a` `TestBound`",
	"- fail-closed: `internal/a` `TestFailsClosed`",
	"- formats: Wire messages; Policy document",
	"- docs: [one](guides/one.md); [two](reference/two.md#part)",
	"- qualification: `testdata/qualify/result.json`",
	"- limits: [the limits](#row-a)",
}

func page(items ...string) []string {
	lines := []string{"# Status", "", "## Details", "", "### row-a", "", "Prose.", "", testreport.ChecklistHeader, ""}
	return append(append(lines, items...), "", "### row-b", "", "Prose.")
}

func replaced(i int, line string) []string {
	items := slices.Clone(goodItems)
	items[i] = line
	return items
}

func TestParseChecklistsReadsAWellFormedBlock(t *testing.T) {
	blocks, problems := testreport.ParseChecklists(page(goodItems...))
	if len(problems) > 0 || len(blocks) != 1 {
		t.Fatalf("got %d blocks and problems %q, want one block and none", len(blocks), problems)
	}
	b := blocks[0]
	if b.Row != "row-a" || b.Line != 9 || len(b.Items) != len(testreport.ChecklistItems) {
		t.Fatalf("got row %q at line %d with %d items", b.Row, b.Line, len(b.Items))
	}
	wantTests := []testreport.EvidenceTest{{Dir: "internal/a", Name: "TestRefusesA"}, {Dir: "internal/a/b", Name: "TestRefusesB"}}
	if got := b.Item(testreport.ItemAdversarial).Tests; !slices.Equal(got, wantTests) {
		t.Errorf("adversarial: got %v, want %v", got, wantTests)
	}
	for name, want := range map[string][]string{
		testreport.ItemFormats:       {"Wire messages", "Policy document"},
		testreport.ItemDocs:          {"guides/one.md", "reference/two.md#part"},
		testreport.ItemQualification: {"testdata/qualify/result.json"},
		testreport.ItemLimits:        {"#row-a"},
	} {
		if got := b.Item(name).Values; !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
	if got := b.Item(testreport.ItemLimits).Line; got != 17 {
		t.Errorf("limits sits at line %d, want 17", got)
	}
}

func TestParseChecklistsReadsNotApplicableAndNoneKnown(t *testing.T) {
	items := slices.Clone(goodItems)
	items[0] = "- adversarial: n/a: the project row decides nothing"
	items[5] = "- qualification: n/a: no qualification run exists yet"
	items[6] = "- limits: none known"
	blocks, problems := testreport.ParseChecklists(page(items...))
	if len(problems) > 0 || len(blocks) != 1 {
		t.Fatalf("got %d blocks and problems %q", len(blocks), problems)
	}
	b := blocks[0]
	if got := b.Item(testreport.ItemAdversarial); got.NA != "the project row decides nothing" || len(got.Tests) != 0 {
		t.Errorf("adversarial: got %+v", got)
	}
	if got := b.Item(testreport.ItemLimits); got.NA != "" || len(got.Values) != 0 {
		t.Errorf("limits: got %+v, want none known", got)
	}
}

func TestParseChecklistsRefusesWhatTheGrammarDoesNot(t *testing.T) {
	cases := []struct {
		name  string
		lines []string
		want  string
	}{
		{"no blank line after the header", append([]string{"## Details", "### row-a", testreport.ChecklistHeader}, goodItems...), "is not blank"},
		{"an item missing", page(goodItems[:6]...), `want the item "- limits: ...`},
		{"the page ends inside the block", append([]string{"## Details", "### row-a", testreport.ChecklistHeader, ""}, goodItems[:6]...), `ends before its item "limits"`},
		{"items out of order", page(append([]string{goodItems[1], goodItems[0]}, goodItems[2:]...)...), `want the item "- adversarial: ...`},
		{"an eighth line", page(append(slices.Clone(goodItems), "- more: x")...), "holds a line after its item"},
		{"a test without its directory", page(replaced(0, "- adversarial: `TestRefusesA`")...), "is not `<dir>` `TestName`"},
		{"a benchmark named as a test", page(replaced(1, "- bounds: `internal/a` `BenchmarkBound`")...), "is not `<dir>` `TestName`"},
		{"a name go test does not run", page(replaced(1, "- bounds: `internal/a` `Testbound`")...), "is not `<dir>` `TestName`"},
		{"a directory outside the root", page(replaced(2, "- fail-closed: `../a` `TestFailsClosed`")...), "not a directory relative to the root"},
		{"an absolute directory", page(replaced(2, "- fail-closed: `/a` `TestFailsClosed`")...), "not a directory relative to the root"},
		{"an empty test item", page(replaced(2, "- fail-closed: ")...), `want the item "- fail-closed: ...`},
		{"a format in a code span", page(replaced(3, "- formats: `Wire messages`")...), "is not the text of a format cell"},
		{"a docs entry that is no link", page(replaced(4, "- docs: guides/one.md")...), "is not a link to a page"},
		{"a docs link to this page's anchor", page(replaced(4, "- docs: [x](#row-a)")...), "is not a link to a page"},
		{"a docs link off the tree", page(replaced(4, "- docs: [x](https://example.com/a.md)")...), "is not a link to a page"},
		{"docs as n/a", page(replaced(4, "- docs: n/a: there is no page for it")...), "it cannot be n/a"},
		{"two qualification paths", page(replaced(5, "- qualification: `a.json`; `b.json`")...), "is not one path relative to the root"},
		{"a qualification path outside the root", page(replaced(5, "- qualification: `../a.json`")...), "is not one path relative to the root"},
		{"limits as a page without a heading", page(replaced(6, "- limits: [x](guides/one.md)")...), "is not one link to a heading"},
		{"limits as an empty fragment", page(replaced(6, "- limits: [x](guides/one.md#)")...), "is not one link to a heading"},
		{"limits as n/a", page(replaced(6, "- limits: n/a: nothing limits this at all")...), "it cannot be n/a"},
		{"an n/a reason of three words", page(replaced(5, "- qualification: n/a: no run yet")...), "has fewer than 4 words"},
		{"a block outside the details", append([]string{"## Components", "", testreport.ChecklistHeader, ""}, goodItems...), "outside a row's details"},
		{"a block under a row's heading after the details", append([]string{"## Details", "### row-a", "## Later", "### row-a", "", testreport.ChecklistHeader, ""}, goodItems...), "outside a row's details"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, problems := testreport.ParseChecklists(tc.lines)
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.want) }) {
				t.Errorf("problems %q hold no %q", problems, tc.want)
			}
		})
	}
}

func TestParseChecklistsSkipsHTMLComments(t *testing.T) {
	commented := append(append([]string{"## Details", "### row-a", "", "<!--", testreport.ChecklistHeader, ""}, goodItems...), "-->")
	if blocks, problems := testreport.ParseChecklists(commented); len(blocks) != 0 || len(problems) != 0 {
		t.Errorf("got %d blocks and problems %q from a comment, want none", len(blocks), problems)
	}
	heading := append([]string{"## Details", "### row-a", "", "<!-- ### row-z -->", "<!--", "### row-y", "-->", testreport.ChecklistHeader, ""}, goodItems...)
	blocks, problems := testreport.ParseChecklists(heading)
	if len(problems) != 0 || len(blocks) != 1 || blocks[0].Row != "row-a" {
		t.Errorf("got blocks %+v and problems %q, want one block under row-a", blocks, problems)
	}
}

func TestParseChecklistsSkipsFencedCode(t *testing.T) {
	lines := []string{"## Details", "### row-a", "", "```", testreport.ChecklistHeader, "", "- adversarial: nonsense", "```", "", "Prose."}
	blocks, problems := testreport.ParseChecklists(lines)
	if len(blocks) != 0 || len(problems) != 0 {
		t.Errorf("got %d blocks and problems %q from fenced code, want none", len(blocks), problems)
	}
}

func TestEvidenceTestsNamesEachTestOnce(t *testing.T) {
	items := slices.Clone(goodItems)
	items[1] = "- bounds: `internal/a` `TestRefusesA`"
	blocks, problems := testreport.ParseChecklists(page(items...))
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	want := []testreport.EvidenceTest{
		{Dir: "internal/a", Name: "TestRefusesA"},
		{Dir: "internal/a/b", Name: "TestRefusesB"},
		{Dir: "internal/a", Name: "TestFailsClosed"},
	}
	if got := testreport.EvidenceTests(blocks); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestEvidenceRunsNamesTheModulesTests(t *testing.T) {
	text := strings.Join(page(goodItems...), "\r\n") + "\r\n"
	got, err := testreport.EvidenceRuns("example.com/m", []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	want := testreport.ExpectedRuns{
		{Package: "example.com/m/internal/a", Test: "TestRefusesA"},
		{Package: "example.com/m/internal/a/b", Test: "TestRefusesB"},
		{Package: "example.com/m/internal/a", Test: "TestBound"},
		{Package: "example.com/m/internal/a", Test: "TestFailsClosed"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestEvidenceRunsRefusesAPageThatDoesNotRead(t *testing.T) {
	text := strings.Join(page(goodItems[:6]...), "\n")
	if _, err := testreport.EvidenceRuns("example.com/m", []byte(text)); !errors.Is(err, testreport.ErrChecklist) {
		t.Fatalf("err = %v, want %v", err, testreport.ErrChecklist)
	}
}
