package formatcompat

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const plantedPage = "intro\n\n" + versionsHeader + "\n| --- | --- | --- | --- | --- | --- |\n" +
	"| Notes (`schema_version`) | `notes` | `1.1` | `1.x` | `experimental` | [x](x.md) |\n" +
	"| Marks (`kind`) | `notes` | `mark/v1alpha2` | `mark/v1alpha1`, `mark/v1alpha2` | `experimental` | [x](x.md) |\n" +
	"| Tags | `notes` | unversioned | unversioned | `experimental` | [x](x.md) |\n" +
	"| Report (`kind`) | `notes` | `report/v1alpha1` | — | `experimental` | [x](x.md) |\n\nafter\n"

// The planted reader's refusals: of a line it cannot split, and of a
// version, kind or key it does not read.
var (
	errPlantedLine  = errors.New("planted: a malformed line")
	errPlantedValue = errors.New("planted: refused")
)

// plantedReader reads lines of "key value": a name of any value, a version
// of 1.0 or 1.1 and a kind of mark/v1alpha1 or mark/v1alpha2. Its refusal
// quotes the key and the value.
func plantedReader(path string) error {
	b, err := os.ReadFile(path) //nolint:gosec // G304: a file the test planted
	if err != nil {
		return err
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		k, v, ok := strings.Cut(line, " ")
		switch {
		case !ok:
			return errPlantedLine
		case k == "name":
		case k == "version" && (v == "1.0" || v == "1.1"):
		case k == "kind" && (v == "mark/v1alpha1" || v == "mark/v1alpha2"):
		default:
			return fmt.Errorf("%w: %s %s", errPlantedValue, k, v)
		}
	}
	return nil
}

// errPlantedKind is a sentinel a reader keeps for a kind refusal alone.
var errPlantedKind = errors.New("planted: kind")

// jsonReader reads one JSON object whose only member is name. Its refusal
// names nothing of what it refuses.
func jsonReader(path string) error {
	b, err := os.ReadFile(path) //nolint:gosec // G304: a file the test planted
	if err != nil {
		return err
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return errPlantedLine
	}
	for k := range m {
		if k != "name" {
			return errPlantedValue
		}
	}
	return nil
}

// pathReader refuses what plantedReader does, quoting the path it read and
// nothing of what it refuses.
func pathReader(path string) error {
	if err := plantedReader(path); err != nil {
		return fmt.Errorf("%s: %w", path, errors.Unwrap(err))
	}
	return nil
}

func plantedRegistry() map[string]format {
	return map[string]format{
		"Notes":  {read: plantedReader},
		"Marks":  {read: plantedReader},
		"Tags":   {read: plantedReader},
		"Report": {writeOnly: "nothing reads it"},
	}
}

// plantedTree is a fixture tree the planted page and registry pass.
func plantedTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for rel, text := range map[string]string{
		"notes/read-1.1.json":             "name a\nversion 1.1",
		"notes/read-1.0.json":             "name a\nversion 1.0",
		"notes/refuse-major-2.0.json":     "name a\nversion 2.0",
		"marks/read-v1alpha1.json":        "name a\nkind mark/v1alpha1",
		"marks/read-v1alpha2.json":        "name a\nkind mark/v1alpha2",
		"marks/refuse-kind-v1alpha9.json": "name a\nkind mark/v1alpha9",
		"tags/read.yaml":                  "name a",
		"tags/refuse-key-colour.yaml":     "name a\ncolour red",
	} {
		plant(t, root, rel, text)
	}
	return root
}

func plant(t *testing.T, root, rel, text string) {
	t.Helper()
	p := filepath.Join(root, fixturesDir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// with is the registry with one row's format changed.
func with(name string, change func(*format)) func(map[string]format) {
	return func(r map[string]format) {
		f := r[name]
		change(&f)
		r[name] = f
	}
}

// fixtureCase is one change, to the page, the registry or the fixtures, of
// the planted base; want is the problem the two checks must report for it.
type fixtureCase struct {
	page   func(string) string
	reg    func(map[string]format)
	change func(t *testing.T, root string)
	want   string
}

// problems applies the case to the planted base and runs both checks.
func (c fixtureCase) problems(t *testing.T) []string {
	t.Helper()
	page, reg, root := plantedPage, plantedRegistry(), plantedTree(t)
	if c.page != nil {
		page = c.page(page)
	}
	if c.reg != nil {
		c.reg(reg)
	}
	if c.change != nil {
		c.change(t, root)
	}
	rows, err := pageRows(page)
	if err != nil {
		t.Fatal(err)
	}
	problems := coverageProblems(rows, reg, root)
	for _, r := range rows {
		if f := reg[r.name]; f.read != nil && f.gap == "" {
			problems = append(problems, runProblems(f, filepath.Join(root, fixturesDir, slug(r.name)))...)
		}
	}
	return problems
}

// Each change below is one the two checks must refuse; the planted base
// passes both.
func TestTheFixtureChecksRefuseWhatTheyMust(t *testing.T) {
	t.Run("the planted base", func(t *testing.T) {
		if p := (fixtureCase{}).problems(t); len(p) != 0 {
			t.Fatalf("the base does not pass: %v", p)
		}
	})
	stable := func(p string) string {
		return strings.Replace(p, "| `1.x` | `experimental` |", "| `1.x` | `stable` |", 1)
	}
	cases := map[string]fixtureCase{
		"a row with no fixtures": {
			page: func(p string) string {
				return strings.Replace(p, "\n\nafter", "\n| Pins (`version`) | `notes` | `1.0` | `1.x` | `experimental` | [x](x.md) |\n\nafter", 1)
			},
			reg:  func(r map[string]format) { r["Pins"] = format{read: plantedReader} },
			want: "Pins: no fixtures",
		},
		"an empty read fixture": {
			reg: func(r map[string]format) {
				r["Notes"] = format{read: func(path string) error {
					if b, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(b)) == "" { //nolint:gosec // G304: a file the test planted
						return nil
					}
					return plantedReader(path)
				}}
			},
			change: func(t *testing.T, root string) { plant(t, root, "notes/read-1.0.json", "") },
			want:   "read-1.0.json: holds nothing to read",
		},
		"a read fixture of another version than its name": {
			change: func(t *testing.T, root string) { plant(t, root, "notes/read-1.0.json", "name a\nversion 1.1") },
			want:   `read-1.0.json: names no "1.0"`,
		},
		"a numbered row with no major refusal": {
			change: func(t *testing.T, root string) { remove(t, root, "notes/refuse-major-2.0.json") },
			want:   "Notes: no refuse- fixture of a case in [major]",
		},
		"a row with no reader": {
			reg:  func(r map[string]format) { delete(r, "Marks") },
			want: "Marks: the registry has no reader for it",
		},
		"a reader of no row": {
			reg:  func(r map[string]format) { r["Gone"] = format{read: plantedReader} },
			want: `the registry names "Gone"`,
		},
		"a version read with no fixture": {
			change: func(t *testing.T, root string) { remove(t, root, "marks/read-v1alpha1.json") },
			want:   `no read fixture of "v1alpha1"`,
		},
		"the written version of an any-minor row with no fixture": {
			change: func(t *testing.T, root string) { remove(t, root, "notes/read-1.1.json") },
			want:   `no read fixture of "1.1"`,
		},
		"a version the Read cell does not name": {
			change: func(t *testing.T, root string) { plant(t, root, "notes/read-2.0.json", "name a\nversion 1.0") },
			want:   `reads "2.0", which the Read cell does not name`,
		},
		"an unknown fixture name": {
			change: func(t *testing.T, root string) { plant(t, root, "tags/sample.yaml", "name a") },
			want:   "sample.yaml is not a fixture name",
		},
		"an entry that did not run": {
			change: func(t *testing.T, root string) { plant(t, root, "tags/sample.yaml", "name a") },
			want:   "2 of 3 entries ran",
		},
		"an unknown refusal case": {
			change: func(t *testing.T, root string) { plant(t, root, "tags/refuse-colour-red.yaml", "name a\ncolour red") },
			want:   "refuse-colour-red.yaml is not a fixture name",
		},
		"a kind-named row with no unknown kind": {
			change: func(t *testing.T, root string) { remove(t, root, "marks/refuse-kind-v1alpha9.json") },
			want:   "Marks: no refuse- fixture",
		},
		"an unversioned row with no unknown key": {
			change: func(t *testing.T, root string) { remove(t, root, "tags/refuse-key-colour.yaml") },
			want:   "Tags: no refuse- fixture",
		},
		"a refuse- fixture the reader reads": {
			change: func(t *testing.T, root string) { plant(t, root, "notes/refuse-major-2.0.json", "name a\nversion 1.0") },
			want:   "refuse-major-2.0.json: is read, and its reader must refuse it",
		},
		"a read- fixture the reader refuses": {
			change: func(t *testing.T, root string) {
				plant(t, root, "marks/read-v1alpha2.json", "name a\nkind mark/v1alpha7")
			},
			want: "read-v1alpha2.json: is refused",
		},
		"a refusal that names its token only in the path it quotes": {
			reg:  with("Notes", func(f *format) { f.read = pathReader }),
			want: `refuse-major-2.0.json: is refused by ": planted: refused", which does not name "2.0"`,
		},
		"a refusal that names a longer version": {
			reg: with("Notes", func(f *format) {
				f.read = func(p string) error {
					if err := plantedReader(p); err != nil {
						return fmt.Errorf("%w.1", err)
					}
					return nil
				}
			}),
			want: `is refused by "planted: refused: version 2.0.1", which does not name "2.0"`,
		},
		"a refusal of another line than the token's": {
			change: func(t *testing.T, root string) {
				plant(t, root, "notes/refuse-major-2.0.json", "name b\nversion 2.0\nbroken")
			},
			want: `refuse-major-2.0.json: is no read- fixture with only "2.0" changed`,
		},
		"a token the fixture no longer holds": {
			change: func(t *testing.T, root string) { plant(t, root, "notes/refuse-major-2.0.json", "name a\nversion zz9") },
			want:   `refuse-major-2.0.json: is no read- fixture with only "2.0" changed`,
		},
		"garbage in a refuse- fixture's place": {
			change: func(t *testing.T, root string) { plant(t, root, "marks/refuse-kind-v1alpha9.json", "{not json") },
			want:   `refuse-kind-v1alpha9.json: is no read- fixture with only "v1alpha9" changed`,
		},
		"a major refusal of a major the fixtures read": {
			change: func(t *testing.T, root string) {
				remove(t, root, "notes/refuse-major-2.0.json")
				plant(t, root, "notes/refuse-major-1.5.json", "name a\nversion 1.5")
			},
			want: `plants "1.5", which is no major refusal`,
		},
		"a version refusal that plants no version": {
			change: func(t *testing.T, root string) {
				plant(t, root, "notes/refuse-version-zz9.json", "name a\nversion zz9")
			},
			want: `plants "zz9", which is no version refusal`,
		},
		"a refusal that is not the sentinel the format names": {
			reg:  with("Notes", func(f *format) { f.read, f.names = pathReader, map[string]error{"major": errors.New("other")} }),
			want: `which neither names "2.0" nor wraps "other"`,
		},
		"a sentinel the reader returns for garbage too": {
			reg: with("Notes", func(f *format) {
				f.read = func(p string) error { return errors.Join(errPlantedValue, pathReader(p)) }
				f.names = map[string]error{"major": errPlantedValue}
			}),
			want: `wraps "planted: refused", which the reader returns for garbage too`,
		},
		"a member the reader names for garbage too": {
			reg:  with("Marks", func(f *format) { f.read, f.member = pathReader, "planted" }),
			want: `is refused naming "planted", which the reader names for garbage too`,
		},
		"a member standing in for a key": {
			reg:  with("Tags", func(f *format) { f.read, f.member = pathReader, "refused" }),
			want: `refuse-key-colour.yaml: is refused by ": planted: refused", which does not name "colour"`,
		},
		"a key inserted under another name": {
			change: func(t *testing.T, root string) { plant(t, root, "tags/refuse-key-colour.yaml", "name a\nshade red") },
			want:   `refuse-key-colour.yaml: is no read- fixture with only "colour" changed`,
		},
		"a nameless reason the refusal outgrew": {
			reg:  with("Notes", func(f *format) { f.nameless = map[string]string{"major": "none"} }),
			want: `which names "2.0" after all`,
		},
		"a nameless refusal of a fixture that is no twin": {
			reg: with("Marks", func(f *format) { f.read, f.nameless = pathReader, map[string]string{"kind": "none"} }),
			change: func(t *testing.T, root string) {
				plant(t, root, "marks/refuse-kind-v1alpha9.json", "name b\nkind mark/v1alpha9")
			},
			want: `refuse-kind-v1alpha9.json: is no read- fixture with only "v1alpha9" changed`,
		},
		"a NoTwin reason for a twin": {
			reg: with("Marks", func(f *format) {
				f.noTwin, f.names = map[string]string{"kind": "none"}, map[string]error{"kind": errPlantedValue}
			}),
			want: `its NoTwin reason "none" says none can be`,
		},
		"a NoTwin reason with no sentinel": {
			reg:  with("Marks", func(f *format) { f.noTwin = map[string]string{"kind": "none"} }),
			want: "has no twin and no sentinel of its own case",
		},
		"a key inserted beside a second insertion": {
			change: func(t *testing.T, root string) {
				plant(t, root, "tags/refuse-key-colour.yaml", "shade x\nname a\ncolour red")
			},
			want: `refuse-key-colour.yaml: is no read- fixture with only "colour" changed`,
		},
		"a key inserted that leaves JSON invalid": {
			reg: with("Tags", func(f *format) {
				f.read, f.nameless = jsonReader, map[string]string{"key": "the reader refuses every member alike"}
			}),
			change: func(t *testing.T, root string) {
				plant(t, root, "tags/read.yaml", `{"name":"a"}`)
				plant(t, root, "tags/refuse-key-colour.yaml", `{"name":"a","colour":}`)
			},
			want: `refuse-key-colour.yaml: is no read- fixture with only "colour" changed`,
		},
		"a nameless form": {
			reg: with("Tags", func(f *format) { f.nameless = map[string]string{"form": "none"} }),
			change: func(t *testing.T, root string) {
				plant(t, root, "tags/refuse-form-pem.yaml", "-----\nname a\n-----")
			},
			want: `stands for a form, whose refusal must name it`,
		},
		"an exemption for a case no fixture is": {
			reg:  with("Notes", func(f *format) { f.nameless = map[string]string{"kind": "none"} }),
			want: `a nameless for "kind", a case no refuse- fixture is`,
		},
		"an empty nameless reason": {
			reg:  with("Notes", func(f *format) { f.nameless = map[string]string{"major": " "} }),
			want: `the nameless reason for "major" is empty`,
		},
		"an empty NoTwin reason": {
			reg: with("Marks", func(f *format) {
				f.noTwin, f.names = map[string]string{"kind": ""}, map[string]error{"kind": errPlantedValue}
			}),
			want: `the NoTwin reason for "kind" is empty`,
		},
		"a sentinel no refusal needs": {
			reg:  with("Notes", func(f *format) { f.names = map[string]error{"major": errPlantedValue} }),
			want: `every major refusal names its token; drop the case's sentinel`,
		},
		"a nameless reason where the member stands in": {
			reg: with("Marks", func(f *format) {
				f.read, f.member, f.nameless = pathReader, "planted", map[string]string{"kind": "none"}
			}),
			want: `is refused naming "planted", the format's member; drop its nameless reason`,
		},
		"a refusal of a file that is not there": {
			reg: with("Tags", func(f *format) {
				f.nameless = map[string]string{"key": "none"}
				f.read = func(p string) error {
					if plantedReader(p) != nil {
						return fmt.Errorf("open %s.x: %w", p, fs.ErrNotExist)
					}
					return nil
				}
			}),
			want: `refuse-key-colour.yaml: is refused as a file that is not there`,
		},
		"a sentinel of no twin that an empty document gets": {
			reg: with("Marks", func(f *format) {
				f.noTwin, f.names = map[string]string{"kind": "none"}, map[string]error{"kind": errPlantedKind}
				f.read = func(p string) error {
					b, err := os.ReadFile(p) //nolint:gosec // G304: a file the test staged
					if err != nil {
						return err
					}
					if strings.TrimSpace(string(b)) == "{}" {
						return errPlantedKind
					}
					if err := pathReader(p); err != nil && strings.Contains(string(b), "kind") {
						return fmt.Errorf("%w: %w", errPlantedKind, err)
					}
					return pathReader(p)
				}
			}),
			change: func(t *testing.T, root string) {
				plant(t, root, "marks/refuse-kind-v1alpha9.json", "name b\nkind mark/v1alpha9")
			},
			want: `which the reader returns for garbage too ("{}\n")`,
		},
		"a fixture directory of no row": {
			change: func(t *testing.T, root string) { plant(t, root, "gone/read-1.0.json", "name a") },
			want:   "testdata/formats/gone is the fixtures of no row",
		},
		"the fixtures of a write-only row": {
			change: func(t *testing.T, root string) { plant(t, root, "report/read-v1alpha1.json", "name a") },
			want:   "testdata/formats/report is the fixtures of no row",
		},
		"a write-only row the page reads": {
			reg:  func(r map[string]format) { r["Notes"] = format{writeOnly: "nothing reads it"} },
			want: `Notes: read "`,
		},
		"a stable write-only row": {
			page: func(p string) string {
				return strings.Replace(p, "| — | `experimental` |", "| — | `stable` |", 1)
			},
			want: "Report: stable, and nothing reads it, so it has no fixtures",
		},
		"a gap of a stable row": {
			page: stable,
			reg:  func(r map[string]format) { r["Notes"] = format{gap: "none yet", gapRead: "`1.x`"} },
			want: `Notes: stable, and its gap "none yet"`,
		},
		"a gap the Read cell has moved past": {
			page: func(p string) string { return strings.Replace(p, "| `1.x` |", "| `1.x`, `2.x` |", 1) },
			reg:  func(r map[string]format) { r["Notes"] = format{gap: "none yet", gapRead: "`1.x`"} },
			want: `its gap "none yet" was stated for`,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			problems := c.problems(t)
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, c.want) }) {
				t.Errorf("no problem says %q; got %v", c.want, problems)
			}
		})
	}
}

func remove(t *testing.T, root, rel string) {
	t.Helper()
	if err := os.Remove(filepath.Join(root, fixturesDir, rel)); err != nil {
		t.Fatal(err)
	}
}

// The page's cells read as the fixture names spell them.
func TestAReadCellPlansItsFixtures(t *testing.T) {
	cases := []struct {
		read, written string
		class         string
		want          []string
	}{
		{"`1.x`", "`1.0`, `1.1`", classNumbered, []string{"1.0", "1.1"}},
		{"`0.x`", "—", classNumbered, []string{"0.0"}},
		{"`2.0`, `3.0`", "`3.0`", classNumbered, []string{"2.0", "3.0"}},
		{"`reaction-lift/v1alpha2`, `reaction-lift/v1alpha3`", "—", classKind, []string{"v1alpha2", "v1alpha3"}},
		{"`v1alpha1`", "`v1alpha1`", classKind, []string{"v1alpha1"}},
		{"`json-lines` under the mapping", "—", classNamed, []string{"json-lines"}},
		{unversioned, unversioned, classUnversioned, []string{""}},
		{nothingReads, "`3`", classWriteOnly, nil},
	}
	for _, c := range cases {
		page := versionsHeader + "\n| --- |\n| F (`v`) | `o` | " + c.written + " | " + c.read + " | `experimental` | [x](x.md) |\n"
		rows, err := pageRows(page)
		if err != nil {
			t.Fatal(err)
		}
		if p := planOf(rows[0]); p.class != c.class || !slices.Equal(p.want, c.want) {
			t.Errorf("read %s, written %s: planned %s %q, want %s %q", c.read, c.written, p.class, p.want, c.class, c.want)
		}
	}
	if p := planOf(formatRow{read: "`1.x`", readValues: []string{"1.x"}}); !p.allows("1.7") || p.allows("2.0") || p.allows("1.7.1") {
		t.Errorf("an any-minor row allows %v", p)
	}
}

// A fixture's name says what it is; anything else is no fixture.
func TestAFixtureNameReadsAsItsParts(t *testing.T) {
	for name, want := range map[string]fixture{
		"read.yaml":                 {file: "read.yaml", read: true, tokens: []string{""}},
		"read-1.0.jsonl":            {file: "read-1.0.jsonl", read: true, tokens: []string{"1.0"}},
		"read-1.41.0+1.11.1":        {file: "read-1.41.0+1.11.1", read: true, tokens: []string{"1.41.0", "1.11.1"}},
		"refuse-major-2.0.json":     {file: "refuse-major-2.0.json", refusal: "major", names: "2.0"},
		"refuse-key-api-token.yaml": {file: "refuse-key-api-token.yaml", refusal: "key", names: "api-token"},
	} {
		got, ok := parseFixture(name, name == "read-1.41.0+1.11.1")
		if !ok || got.file != want.file || got.read != want.read || !slices.Equal(got.tokens, want.tokens) || got.refusal != want.refusal || got.names != want.names {
			t.Errorf("%s: read as %+v, %t; want %+v", name, got, ok, want)
		}
	}
	for _, name := range []string{"README.md", "read-.json", "refuse-major.json", "refuse-other-x.json", "notes", "read-1.0+.json"} {
		if f, ok := parseFixture(name, false); ok {
			t.Errorf("%s: read as %+v, want no fixture", name, f)
		}
	}
}
