package docscheck

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/guardana/control/internal/docscheck/anchor"
	"github.com/guardana/control/internal/testreport"
)

const versionsPage = "docs/reference/versions.md"

var (
	casesDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
	treeCommit  = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// versionFormat is one row of the versions page's format tables.
type versionFormat struct {
	owner, stability string
}

// formatTable is every format table of the versions page read as one: a
// table whose first column is Format, each row keyed by its Format cell's
// text before the parenthesis.
type formatTable struct {
	rows     map[string]versionFormat
	owners   bool
	readings []string
}

// readFormatTables reads the format tables of the versions page in lines.
// Tables that disagree on an Owner column, a format named twice and a page
// with no format table are its problems.
func readFormatTables(lines []string) formatTable {
	t := formatTable{rows: map[string]versionFormat{}}
	var head []string
	tables := 0
	for _, line := range lines {
		s := strings.TrimSpace(line)
		switch {
		case !strings.HasPrefix(s, "|"):
			head = nil
		case head == nil:
			head = tableCells(s)
			if head[0] != "Format" {
				continue
			}
			if tables++; tables > 1 && t.owners != slices.Contains(head, "Owner") {
				t.readings = append(t.readings, versionsPage+": its Format tables disagree on an Owner column")
			}
			t.owners = t.owners || slices.Contains(head, "Owner")
		case !tableSeparator.MatchString(s) && head[0] == "Format":
			t.add(tableCells(s), head)
		}
	}
	if tables == 0 {
		t.readings = append(t.readings, versionsPage+": no table whose first column is Format")
	}
	return t
}

func (t *formatTable) add(cells, head []string) {
	name, _, _ := strings.Cut(cells[0], " (")
	name = strings.TrimSpace(name)
	if _, dup := t.rows[name]; dup {
		t.readings = append(t.readings, fmt.Sprintf("%s: the format %q is named twice", versionsPage, name))
	}
	t.rows[name] = versionFormat{strings.Trim(cell(cells, head, "Owner"), "`"), cell(cells, head, "Stability")}
}

func cell(cells, head []string, name string) string {
	if i := slices.Index(head, name); i >= 0 && i < len(cells) {
		return cells[i]
	}
	return ""
}

// problems judges one format a row names, its own or one it reads or
// writes: the versions page holds it, and it is stable.
func (t formatTable) problems(name string) []string {
	f, ok := t.rows[name]
	switch {
	case !ok:
		return []string{fmt.Sprintf("%q names no row of %s", name, versionsPage)}
	case f.stability != "`stable`":
		return []string{fmt.Sprintf("%q is %s in %s, not `stable`", name, f.stability, versionsPage)}
	}
	return nil
}

// formatOwnerProblems holds the versions page's owners to the checklists:
// every Owner is a row of the status page, and every implemented row names
// each format the page gives it, so a row that owns a format cannot give its
// formats as n/a. A row may name more, a format it reads or writes. A page
// with no Owner column fails.
func formatOwnerProblems(rows []componentRow, blocks []testreport.Checklist, t formatTable) []string {
	problems := slices.Clone(t.readings)
	if !t.owners {
		return append(problems, versionsPage+" has no Owner column, so no format is tied to the row that owns it")
	}
	ids := map[string]componentRow{}
	for _, r := range rows {
		ids[r.id] = r
	}
	for _, name := range sortedKeys(t.rows) {
		if _, ok := ids[t.rows[name].owner]; !ok {
			problems = append(problems, fmt.Sprintf("%s: %q names the owner %q, which is no row of docs/status.md", versionsPage, name, t.rows[name].owner))
		}
	}
	for _, b := range blocks {
		if ids[b.Row].label != "implemented" {
			continue
		}
		item := b.Item(testreport.ItemFormats)
		for _, name := range sortedKeys(t.rows) {
			if t.rows[name].owner != b.Row || slices.Contains(item.Values, name) {
				continue
			}
			problems = append(problems, fmt.Sprintf("%q owns %q in %s, and its formats item (%s) does not name it", b.Row, name, versionsPage, formatsText(item)))
		}
	}
	return problems
}

func formatsText(item testreport.ChecklistItem) string {
	if item.NA != "" {
		return "n/a: " + item.NA
	}
	return strings.Join(item.Values, "; ")
}

// pageLinkProblem says why a link of the status page does not lead to a
// page: it is not a Markdown file under docs/ or the root README.md or
// ROADMAP.md, or its fragment names no heading there.
func (in evidenceInput) pageLinkProblem(target string) string {
	page, fragment, hasFragment := strings.Cut(target, "#")
	rel := path.Join("docs", page)
	if !strings.HasSuffix(rel, ".md") || !strings.HasPrefix(rel, "docs/") && rel != "README.md" && rel != "ROADMAP.md" {
		return "is not a page under docs/, README.md or ROADMAP.md"
	}
	data, err := fs.ReadFile(in.fsys, rel)
	switch {
	case err != nil:
		return "resolves to no page"
	case hasFragment && !anchorsIn(strings.Split(string(data), "\n"))[fragment]:
		return fmt.Sprintf("names no heading of %s", rel)
	}
	return ""
}

// limitsProblem says why a limits link does not lead to the text that
// states the row's limits: on the status page it has to be the row's own
// section, and on another page a heading there.
func (in evidenceInput) limitsProblem(rowID, target string) string {
	if fragment, ok := strings.CutPrefix(target, "#"); ok {
		if fragment != anchor.Of(rowID) {
			return "is not this row's own section of docs/status.md"
		}
		return ""
	}
	return in.pageLinkProblem(target)
}

// qualificationProblem says why the file at rel is no qualification result:
// it is missing, or is not a JSON object naming a cases_digest of 64 and a
// tree of 40 lowercase hex digits.
func qualificationProblem(fsys fs.FS, rel string) string {
	data, err := fs.ReadFile(fsys, rel)
	if err != nil {
		return "does not exist"
	}
	var result struct {
		CasesDigest string `json:"cases_digest"`
		Tree        string `json:"tree"`
	}
	switch {
	case json.Unmarshal(data, &result) != nil:
		return "is not a JSON object"
	case !casesDigest.MatchString(result.CasesDigest):
		return "names no cases_digest of 64 lowercase hex digits"
	case !treeCommit.MatchString(result.Tree):
		return "names no tree of 40 lowercase hex digits"
	}
	return ""
}

// TestEvidenceFormatsAreOwnedAndStable is the reverse of the formats item:
// what the versions page gives each implemented row is what its checklist
// names. It fails while the page has no Owner column.
func TestEvidenceFormatsAreOwnedAndStable(t *testing.T) {
	in := repoEvidenceInput(t)
	blocks, problems := testreport.ParseChecklists(in.status)
	if len(problems) > 0 || len(blocks) == 0 {
		t.Fatalf("the promotion checklists do not read: %d blocks, %q", len(blocks), problems)
	}
	report(t, versionsPage, formatOwnerProblems(in.rows, blocks, readFormatTables(in.versions)))
}
