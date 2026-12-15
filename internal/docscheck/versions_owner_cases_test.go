package docscheck

import (
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"
)

// Each change below, to the page, to what the tree holds or to what the test
// knows, is one the Owner column and the unversioned rows must refuse; the
// base it changes passes.
func TestVersionsOwnersAndUnversionedRowsRefuseADisagreement(t *testing.T) {
	page, err := fs.ReadFile(repoFS(t), versionsDoc)
	if err != nil {
		t.Fatalf("reading %s: %v", versionsDoc, err)
	}
	base := versionFactsOf(t)
	if p := versionProblems(page, base, versionSpecs()); len(p) != 0 {
		t.Fatalf("the base the cases change does not pass: %v", p)
	}
	const (
		liftRow   = "| Lift (`kind`) | `run-stop` | `reaction-lift/v1alpha3`"
		configRow = "| Configuration file | `mcp-gateway` | unversioned | unversioned |"
		spoolCode = "internal/spool/frame.go#readRecord"
	)
	edit := func(from, to string) func(string) string {
		return func(s string) string { return strings.Replace(s, from, to, 1) }
	}
	cases := map[string]struct {
		page  func(string) string
		facts func(*versionFacts)
		specs func(map[string]versionSpec)
		want  string
	}{
		"a row with no owner": {
			page: edit(liftRow, "| Lift (`kind`) | — | `reaction-lift/v1alpha3`"),
			want: "Lift: no owner",
		},
		"an owner not in backticks": {
			page: edit(liftRow, "| Lift (`kind`) | run-stop | `reaction-lift/v1alpha3`"),
			want: "Lift: no owner",
		},
		"two owners": {
			page: edit(liftRow, "| Lift (`kind`) | `run-stop`, `run-supervision` | `reaction-lift/v1alpha3`"),
			want: "Lift: no owner",
		},
		"an owner the page and the spec agree on that is no pinned status id": {
			page: edit(liftRow, "| Lift (`kind`) | `run-stops` | `reaction-lift/v1alpha3`"),
			specs: func(s map[string]versionSpec) {
				spec := s["Lift"]
				spec.owner = "run-stops"
				s["Lift"] = spec
			},
			want: `owner "run-stops" is not a status id pinned`,
		},
		"an owner the pinned list no longer holds": {
			facts: func(f *versionFacts) {
				f.ids = slices.DeleteFunc(slices.Clone(f.ids), func(id string) bool { return id == "evidence-spool" })
			},
			want: `owner "evidence-spool" is not a status id pinned`,
		},
		"two rows of one format": {
			page: func(s string) string {
				line := s[strings.Index(s, configRow):]
				line = line[:strings.Index(line, "\n")+1]
				return strings.Replace(s, line, line+line, 1)
			},
			want: `"Configuration file" has two rows`,
		},
		"an invented unversioned row": {
			page: edit("\n\n"+versionsAfterTable, "\n| Notes file | `run-stop` | unversioned | unversioned | `experimental` | [x](x.md) |\n\n"+versionsAfterTable),
			want: `"Notes file" is a format this test does not know`,
		},
		"an unversioned row whose code is gone": {
			facts: func(f *versionFacts) {
				f.funcs = maps.Clone(f.funcs)
				delete(f.funcs, spoolCode)
			},
			want: spoolCode + " is no longer in the code",
		},
		"an unversioned spec naming code the tree never held": {
			specs: func(s map[string]versionSpec) {
				s["Evidence spool frames"] = versionSpec{owner: "evidence-spool", code: []string{"internal/spool/frame.go#readFrame"}}
			},
			want: "internal/spool/frame.go#readFrame is no longer in the code",
		},
		"an unversioned spec naming no code": {
			specs: func(s map[string]versionSpec) { s["Evidence spool frames"] = versionSpec{owner: "evidence-spool"} },
			want:  "Evidence spool frames: unversioned, and versionSpecs names no function",
		},
		"a versioned format spelt unversioned": {
			page: edit(liftRow+", `reaction-lift/v1alpha4` | `reaction-lift/v1alpha2`, `reaction-lift/v1alpha3`, `reaction-lift/v1alpha4` |",
				"| Lift (`kind`) | `run-stop` | unversioned | unversioned |"),
			want: "Lift: spelt unversioned, and the code holds its versions",
		},
		"one cell spelt unversioned": {
			page: edit(configRow, "| Configuration file | `mcp-gateway` | unversioned | — |"),
			want: "an unversioned format spells both unversioned",
		},
		"a format moved to another component by the page alone": {
			page: edit("| `policy-keys` | unversioned | unversioned | `stable` | [contracts.md]", "| `web-ui` | unversioned | unversioned | `stable` | [contracts.md]"),
			want: `Signed envelope: owner "web-ui", and versionSpecs pins "policy-keys"`,
		},
		"a versioned format moved to another component by the page alone": {
			page: edit("| Freshness statement (`kind`) | `policy-matcher` |", "| Freshness statement (`kind`) | `policy-refresh` |"),
			want: `Freshness statement: owner "policy-refresh", and versionSpecs pins "policy-matcher"`,
		},
		"a marker the code changed": {
			facts: func(f *versionFacts) {
				f.found = maps.Clone(f.found)
				f.found["internal/notify/state.go#heldMarkerBody"] = "2"
			},
			want: "written [1], the code writes [1 2]",
		},
		"a marker gone from the code": {
			facts: func(f *versionFacts) {
				f.found = maps.Clone(f.found)
				delete(f.found, "internal/notify/state.go#markerBody")
			},
			want: "internal/notify/state.go#markerBody is no longer in the code",
		},
		"a stable format whose owner is experimental": {
			page: edit("| Policy case labels (`kind`) | `candidate-policy` | — | `policy-case-labels/v1alpha1` | `experimental` |",
				"| Policy case labels (`kind`) | `candidate-policy` | — | `policy-case-labels/v1alpha1` | `stable` |"),
			specs: func(s map[string]versionSpec) {
				spec := s["Policy case labels"]
				spec.stable = true
				s["Policy case labels"] = spec
			},
			want: `Policy case labels: stable, and its owner "candidate-policy" is labelled "experimental"`,
		},
		"a stable format whose owner loses its implemented label": {
			facts: func(f *versionFacts) {
				f.labels = maps.Clone(f.labels)
				f.labels["policy-keys"] = "experimental"
			},
			want: `Public key line: stable, and its owner "policy-keys" is labelled "experimental"`,
		},
		"an unversioned format given a version": {
			page: edit(configRow, "| Configuration file | `mcp-gateway` | `1.0` | `1.x` |"),
			want: "Configuration file: the row spells versions, and versionSpecs names it unversioned",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			changed, facts, specs := string(page), base, versionSpecs()
			if c.page != nil {
				changed = c.page(changed)
			}
			if c.facts != nil {
				c.facts(&facts)
			}
			if c.specs != nil {
				c.specs(specs)
			}
			if changed == string(page) && c.facts == nil && c.specs == nil {
				t.Fatal("the change changed nothing")
			}
			problems := versionProblems([]byte(changed), facts, specs)
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, c.want) }) {
				t.Errorf("no problem says %q; got %v", c.want, problems)
			}
		})
	}
}

// The scan names a method by its receiver's type, through a pointer and type
// parameters alike.
func TestFileFuncsNameMethodsByTheirType(t *testing.T) {
	src := `package p
func plain() {}
func (s *state) start() {}
func (l list[T]) read() {}
func (m pair[K, V]) both() {}
`
	f, err := parser.ParseFile(token.NewFileSet(), "p.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"p.go#plain", "p.go#state.start", "p.go#list.read", "p.go#pair.both"}
	if got := fileFuncs("p.go", f); !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
}

// A marker gives the number before its newline, and a value of another form
// is kept whole, which no row spells.
func TestMarkerVersionReadsTheNumberBeforeTheNewline(t *testing.T) {
	for in, want := range map[string]string{
		"notify-state 1\n":       "1",
		"notify-held-state 12\n": "12",
		"notify-state\n":         "notify-state\n",
		"notify-state 1":         "notify-state 1",
		"notify-state 1 \n":      "notify-state 1 \n",
		"Notify-state 1\n":       "Notify-state 1\n",
	} {
		if got := markerVersion(in); got != want {
			t.Errorf("markerVersion(%q) = %q, want %q", in, got, want)
		}
	}
}
