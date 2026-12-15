package testreport

// The promotion checklist a row of docs/status.md carries in its details: a
// "Promotion checklist:" line, a blank line, and seven list items in a fixed
// order, each naming the evidence for one claim. The documentation check
// judges what the evidence names; SummarizeEvidence fails a run in which a
// test it names did not pass.

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

// ErrChecklist is returned for a status page whose promotion checklists do
// not read.
var ErrChecklist = errors.New("testreport: a promotion checklist does not read")

// ChecklistHeader opens a block.
const ChecklistHeader = "Promotion checklist:"

// The items of a block, in the order a block lists them.
const (
	ItemAdversarial   = "adversarial"
	ItemBounds        = "bounds"
	ItemFailClosed    = "fail-closed"
	ItemFormats       = "formats"
	ItemDocs          = "docs"
	ItemQualification = "qualification"
	ItemLimits        = "limits"
)

// ChecklistItems is every item of a block, in order.
var ChecklistItems = []string{ItemAdversarial, ItemBounds, ItemFailClosed, ItemFormats, ItemDocs, ItemQualification, ItemLimits}

// TestItems are the items whose evidence is a test.
var TestItems = []string{ItemAdversarial, ItemBounds, ItemFailClosed}

// MinReasonWords is the fewest words an n/a reason may hold.
const MinReasonWords = 4

// NoLimitsKnown is the limits item's evidence when no limit is stated.
const NoLimitsKnown = "none known"

var (
	itemLine  = regexp.MustCompile(`^- ([a-z-]+): (.+)$`)
	testRef   = regexp.MustCompile("^`([^`\\s]+)` `(Test(?:[A-Z0-9_][A-Za-z0-9_]*)?)`$")
	pathRef   = regexp.MustCompile("^`([^`\\s]+)`$")
	pageLink  = regexp.MustCompile(`^\[[^\]]+\]\(([^()\s]+)\)$`)
	notApplic = "n/a: "
)

// EvidenceTest names one top-level test: the directory of its package, relative to
// the repository's root, and its name.
type EvidenceTest struct {
	Dir, Name string
}

// ChecklistItem is one item of a block. NA holds the reason of an item given as n/a;
// otherwise Tests holds a test item's tests and Values the other items'
// evidence: format names, link targets, the qualification path, or the
// limits anchor, which is empty for none known.
type ChecklistItem struct {
	Name   string
	Line   int
	NA     string
	Tests  []EvidenceTest
	Values []string
}

// Checklist is one block, under the details heading Row.
type Checklist struct {
	Row   string
	Line  int
	Items []ChecklistItem
}

// Item returns the block's item of that name.
func (b Checklist) Item(name string) ChecklistItem {
	for _, it := range b.Items {
		if it.Name == name {
			return it
		}
	}
	return ChecklistItem{Name: name}
}

// ParseChecklists reads every block of the status page in lines, and every problem
// with its grammar. A block counts only under a "### " heading of the
// "## Details" section; one anywhere else is a problem and no block. Fenced
// code and HTML comments are skipped, headings in them included, as the
// documentation check reads the page.
func ParseChecklists(lines []string) ([]Checklist, []string) {
	var blocks []Checklist
	var problems []string
	section, row, fence, comment := "", "", "", false
	for i := 0; i < len(lines); i++ {
		s := strings.TrimSpace(lines[i])
		switch {
		case fence != "" || strings.HasPrefix(s, "```") || strings.HasPrefix(s, "~~~"):
			fence = nextFence(fence, s)
		case comment || strings.HasPrefix(s, "<!--"):
			comment = !strings.Contains(s, "-->")
		case strings.HasPrefix(s, "## "):
			section, row = strings.TrimPrefix(s, "## "), ""
		case strings.HasPrefix(s, "### "):
			row = strings.TrimPrefix(s, "### ")
		case s == ChecklistHeader:
			b, next, more := checklistBlock(lines, i, row)
			problems = append(problems, more...)
			if section == "Details" && row != "" {
				blocks = append(blocks, b)
			} else {
				problems = append(problems, fmt.Sprintf("line %d: a promotion checklist outside a row's details", i+1))
			}
			i = next - 1
		}
	}
	return blocks, problems
}

// nextFence is the fence open after trimmed line s, given the one open
// before it; a fence closes only on the characters it opened with.
func nextFence(open, s string) string {
	switch {
	case open == "":
		return s[:3]
	case strings.HasPrefix(s, open):
		return ""
	}
	return open
}

// checklistBlock reads the block whose header is lines[at], and returns it with the
// index of the first line after it.
func checklistBlock(lines []string, at int, row string) (Checklist, int, []string) {
	b := Checklist{Row: row, Line: at + 1}
	var problems []string
	add := func(n int, format string, a ...any) {
		problems = append(problems, fmt.Sprintf("line %d: %s: ", n, row)+fmt.Sprintf(format, a...))
	}
	i := at + 1
	if i >= len(lines) || strings.TrimSpace(lines[i]) != "" {
		add(at+1, "the line after %q is not blank", ChecklistHeader)
		return b, i, problems
	}
	i++
	for _, want := range ChecklistItems {
		if i >= len(lines) {
			add(len(lines), "the checklist ends before its item %q", want)
			return b, i, problems
		}
		m := itemLine.FindStringSubmatch(lines[i])
		if m == nil || m[1] != want {
			add(i+1, "want the item \"- %s: ...\", got %q", want, lines[i])
			return b, i, problems
		}
		it, err := checklistItem(want, m[2])
		if err != "" {
			add(i+1, "%s: %s", want, err)
		}
		it.Line = i + 1
		b.Items = append(b.Items, it)
		i++
	}
	if i < len(lines) && strings.TrimSpace(lines[i]) != "" {
		add(i+1, "the checklist holds a line after its item %q: %q", ItemLimits, lines[i])
	}
	return b, i, problems
}

// checklistItem reads the evidence of item name, and says what does not read.
func checklistItem(name, text string) (ChecklistItem, string) {
	it := ChecklistItem{Name: name}
	if reason, ok := strings.CutPrefix(text, notApplic); ok {
		it.NA = reason
		switch {
		case name == ItemDocs || name == ItemLimits:
			return it, "it cannot be n/a"
		case len(strings.Fields(reason)) < MinReasonWords:
			return it, fmt.Sprintf("the n/a reason %q has fewer than %d words", reason, MinReasonWords)
		}
		return it, ""
	}
	if name == ItemLimits && text == NoLimitsKnown {
		return it, ""
	}
	for _, ev := range strings.Split(text, "; ") {
		if err := it.add(ev); err != "" {
			return it, err
		}
	}
	return it, ""
}

// add reads one piece of evidence into the item.
func (it *ChecklistItem) add(ev string) string {
	if slices.Contains(TestItems, it.Name) {
		m := testRef.FindStringSubmatch(ev)
		switch {
		case m == nil:
			return fmt.Sprintf("%q is not `<dir>` `TestName`", ev)
		case !cleanPath(m[1]):
			return fmt.Sprintf("%q is not a directory relative to the root", m[1])
		}
		it.Tests = append(it.Tests, EvidenceTest{m[1], m[2]})
		return ""
	}
	r := valueReaders[it.Name]
	value, ok := r.read(ev)
	if !ok || (r.single && len(it.Values) > 0) {
		return fmt.Sprintf(r.refusal, ev)
	}
	it.Values = append(it.Values, value)
	return ""
}

// valueReader reads the evidence of an item that names no test: read gives
// the value one piece of evidence names, single says the item takes one
// piece, and refusal is the problem's format for one that does not read.
type valueReader struct {
	read    func(string) (string, bool)
	single  bool
	refusal string
}

var valueReaders = map[string]valueReader{
	ItemFormats: {func(ev string) (string, bool) {
		return ev, strings.TrimSpace(ev) == ev && ev != "" && !strings.ContainsAny(ev, "`[]()")
	}, false, "%q is not the text of a format cell"},
	ItemDocs: {func(ev string) (string, bool) {
		m := pageLink.FindStringSubmatch(ev)
		return linkTarget(m), m != nil && !strings.HasPrefix(m[1], "#") && !strings.Contains(m[1], "://")
	}, false, "%q is not a link to a page"},
	ItemQualification: {func(ev string) (string, bool) {
		m := pathRef.FindStringSubmatch(ev)
		return linkTarget(m), m != nil && cleanPath(m[1])
	}, true, "%q is not one path relative to the root"},
	ItemLimits: {func(ev string) (string, bool) {
		m := pageLink.FindStringSubmatch(ev)
		return linkTarget(m), m != nil && strings.Contains(m[1], "#") && !strings.HasSuffix(m[1], "#") && !strings.Contains(m[1], "://")
	}, true, "%q is not one link to a heading, or \"" + NoLimitsKnown + "\""},
}

// linkTarget is the first group of a match, or "" for no match.
func linkTarget(m []string) string {
	if m == nil {
		return ""
	}
	return m[1]
}

// cleanPath reports whether p is a clean slash path inside the root.
func cleanPath(p string) bool {
	return p != "." && path.Clean(p) == p && !path.IsAbs(p) && p != ".." && !strings.HasPrefix(p, "../")
}

// EvidenceTests is every test the blocks' test items name, each once, in the order
// the blocks name them.
func EvidenceTests(blocks []Checklist) []EvidenceTest {
	var out []EvidenceTest
	seen := map[EvidenceTest]bool{}
	for _, b := range blocks {
		for _, name := range TestItems {
			for _, t := range b.Item(name).Tests {
				if !seen[t] {
					seen[t] = true
					out = append(out, t)
				}
			}
		}
	}
	return out
}

// EvidenceRuns reads the tests the promotion checklists of the status page
// given name, as tests of the module whose path is given. A page whose
// checklists do not read is refused with ErrChecklist.
func EvidenceRuns(module string, page []byte) (ExpectedRuns, error) {
	text := strings.TrimSuffix(strings.ReplaceAll(string(page), "\r\n", "\n"), "\n")
	blocks, problems := ParseChecklists(strings.Split(text, "\n"))
	if len(problems) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrChecklist, strings.Join(problems, "; "))
	}
	var runs ExpectedRuns
	for _, t := range EvidenceTests(blocks) {
		runs = append(runs, Run{Package: module + "/" + t.Dir, Test: t.Name})
	}
	return runs, nil
}
