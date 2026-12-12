package docscheck

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"unicode"
)

const (
	processPortsFile  = "scripts/process-ports.txt"
	processVersions   = "docs/reference/versions.md"
	processMinFields  = 5
	processCasesName  = "cases.json"
	processCaseFormat = "0.1"
)

type processPort struct {
	at                           int
	name, format, dir, published string
	runners, fields              []string
}

func readProcessPorts(data []byte) []processPort {
	var lines []processPort
	for i, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, " ")
		p := processPort{at: i + 1, fields: f, name: f[0]}
		if len(f) >= processMinFields {
			p.format, p.dir, p.published, p.runners = f[1], f[2], f[3], f[4:]
		}
		lines = append(lines, p)
	}
	return lines
}

// processPortDirs is the conformance directory of every line of
// scripts/process-ports.txt, which unlistedCaseDirs counts as listed beside
// the lines of scripts/ports.txt.
func processPortDirs(fsys fs.FS) (map[string]bool, error) {
	data, err := fs.ReadFile(fsys, processPortsFile)
	if err != nil {
		return nil, err
	}
	dirs := map[string]bool{}
	for _, p := range readProcessPorts(data) {
		if p.dir != "" {
			dirs[p.dir] = true
		}
	}
	return dirs, nil
}

// processPortProblems holds scripts/process-ports.txt to the tree in fsys:
// every line whole, its format a format docs/reference/versions.md names, its
// conformance directory one of testdata/ports that scripts/ports.txt does not
// list, holding a cases file of its port with a negative control for every
// rule, and each runner a file of a known language that names that directory,
// in two languages at least when the port is published.
func processPortProblems(fsys fs.FS) []string {
	data, err := fs.ReadFile(fsys, processPortsFile)
	if err != nil {
		return []string{err.Error()}
	}
	lines := readProcessPorts(data)
	if len(lines) == 0 {
		return []string{processPortsFile + " lists no port"}
	}
	formats, err := versionFormats(fsys)
	if err != nil {
		return []string{err.Error()}
	}
	raw, err := fs.ReadFile(fsys, portsFile)
	if err != nil {
		return []string{err.Error()}
	}
	authority := map[string]bool{}
	for _, p := range readPortLines(raw) {
		authority[p.dir] = true
	}
	var problems []string
	names, dirs := map[string]bool{}, map[string]bool{}
	for _, p := range lines {
		problems = append(problems, processLineProblems(fsys, p, formats, authority)...)
		if names[p.name] || (p.dir != "" && dirs[p.dir]) {
			problems = append(problems, fmt.Sprintf("%s:%d: port %s or directory %s is listed twice", processPortsFile, p.at, p.name, p.dir))
		}
		names[p.name], dirs[p.dir] = true, true
	}
	return problems
}

// processLineProblems holds one line to its fields, its format, its
// conformance directory and its runners.
func processLineProblems(fsys fs.FS, p processPort, formats map[string]bool, authority map[string]bool) []string {
	at := fmt.Sprintf("%s:%d:", processPortsFile, p.at)
	if len(p.fields) < processMinFields || slices.Contains(p.fields, "") {
		return []string{fmt.Sprintf("%s %d field(s), want %d or more, none of them empty", at, len(p.fields), processMinFields)}
	}
	var problems []string
	switch {
	case p.published != "yes" && p.published != "no":
		problems = append(problems, fmt.Sprintf("%s port %s: published is %q, want yes or no", at, p.name, p.published))
	case !formats[p.format]:
		problems = append(problems, fmt.Sprintf("%s port %s: format %s is not a format %s names", at, p.name, p.format, processVersions))
	case path.Dir(p.dir) != portsCases:
		problems = append(problems, fmt.Sprintf("%s port %s: directory %s is not one of %s", at, p.name, p.dir, portsCases))
	case authority[p.dir]:
		problems = append(problems, fmt.Sprintf("%s port %s: directory %s is listed by %s too", at, p.name, p.dir, portsFile))
	}
	problems = append(problems, processSuiteProblems(fsys, p)...)
	return append(problems, runnerProblems(fsys, p)...)
}

// processSuiteProblems refuses a conformance directory with no cases file of
// its port in format 0.1, a case with no rule or name or with the id of
// another, and a rule with no case or no negative control.
func processSuiteProblems(fsys fs.FS, p processPort) []string {
	rel := p.dir + "/" + processCasesName
	data, err := fs.ReadFile(fsys, rel)
	if err != nil {
		return []string{fmt.Sprintf("port %s: suite %s is absent: %v", p.name, rel, err)}
	}
	var file struct {
		Port   string `json:"port"`
		Format string `json:"format"`
		Cases  []struct {
			Rule    string `json:"rule"`
			Case    string `json:"case"`
			Control bool   `json:"control"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return []string{fmt.Sprintf("port %s: %s: %v", p.name, rel, err)}
	}
	var problems []string
	if file.Port != p.name || file.Format != processCaseFormat {
		problems = append(problems, fmt.Sprintf("port %s: %s is of port %q in format %q, want %q in %q", p.name, rel, file.Port, file.Format, p.name, processCaseFormat))
	}
	seen, ids := map[string][2]int{}, map[string]bool{}
	for i, c := range file.Cases {
		id := c.Rule + "/" + c.Case
		if c.Rule == "" || c.Case == "" || ids[id] {
			problems = append(problems, fmt.Sprintf("port %s: %s: case %d has no rule, no name, or the id %q of another", p.name, rel, i, id))
		}
		ids[id] = true
		n := seen[c.Rule]
		n[boolIndex(c.Control)]++
		seen[c.Rule] = n
	}
	for _, problem := range uncontrolledRules(seen) {
		problems = append(problems, fmt.Sprintf("port %s: %s: %s", p.name, rel, problem))
	}
	return problems
}

// versionFormats is every format docs/reference/versions.md names in a
// table row's first cell, as "(`<format>`)"; a row whose version is carried
// by its `kind` member names each kind its version cells hold.
func versionFormats(fsys fs.FS) (map[string]bool, error) {
	data, err := fs.ReadFile(fsys, processVersions)
	if err != nil {
		return nil, err
	}
	formats := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		for _, format := range rowFormats(line) {
			formats[format] = true
		}
	}
	if len(formats) == 0 {
		return nil, fmt.Errorf("%s names no format in a table row", processVersions)
	}
	return formats, nil
}

// rowFormats reads the formats one versions table row of six cells names:
// the identifier in its first cell, or, where that cell names a member such
// as `kind` or `version`, the format identifiers its Written and Read cells
// hold.
func rowFormats(line string) []string {
	cells := strings.Split(line, "|")
	if !strings.HasPrefix(line, "| ") || len(cells) != 8 {
		return nil
	}
	_, rest, ok := strings.Cut(cells[1], "(`")
	if !ok {
		return nil
	}
	named, _, ok := strings.Cut(rest, "`)")
	if !ok {
		return nil
	}
	if isFormatID(named) {
		return []string{named}
	}
	var held []string
	for _, value := range strings.Split(cells[3]+","+cells[4], ",") {
		if value = strings.Trim(strings.TrimSpace(value), "`"); isFormatID(value) {
			held = append(held, value)
		}
	}
	return held
}

// isFormatID tells a format identifier, which holds a slash or a dotted name,
// from a member name and from a version number such as 3.0.
func isFormatID(s string) bool {
	if s == "" || strings.ContainsAny(s, " \t") {
		return false
	}
	return strings.Contains(s, "/") || strings.Contains(s, ".") && strings.ContainsFunc(s, unicode.IsLetter)
}

func TestProcessPortsListEveryPortWhole(t *testing.T) {
	for _, problem := range processPortProblems(repoFS(t)) {
		t.Error(problem)
	}
	data, err := fs.ReadFile(repoFS(t), processPortsFile)
	if err != nil {
		t.Fatal(err)
	}
	if lines := readProcessPorts(data); len(lines) == 0 || lines[0].name != "sensor" {
		t.Errorf("%s does not list the sensor port first: %+v", processPortsFile, lines)
	}
}

// stageProcessPorts copies from the repository what processPortProblems
// reads: both lists, every conformance file, every runner with the driver and
// the inventory of its language, and the versions page.
func stageProcessPorts(t *testing.T) fstest.MapFS {
	t.Helper()
	repo := repoFS(t)
	stage := fstest.MapFS{}
	add := func(rel string) {
		data, err := fs.ReadFile(repo, rel)
		if err != nil {
			t.Fatal(err)
		}
		stage[rel] = &fstest.MapFile{Data: data}
	}
	add(processPortsFile)
	add(portsFile)
	add(processVersions)
	err := fs.WalkDir(repo, portsCases, func(rel string, e fs.DirEntry, err error) error {
		if err == nil && !e.IsDir() {
			add(rel)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range readProcessPorts(stage[processPortsFile].Data) {
		for _, rel := range p.runners {
			add(rel)
			lang := runnerLanguages[path.Ext(rel)]
			for _, file := range []string{lang.driver, lang.inventory} {
				if file != "" {
					add(file)
				}
			}
		}
	}
	return stage
}

// stageGoOnly stages what processPortProblems reads with every port
// unpublished and read by its Go runner alone, the shape the planted cases
// edit, and returns the sensor port's line as staged.
func stageGoOnly(t *testing.T) (fstest.MapFS, string) {
	t.Helper()
	stage := stageProcessPorts(t)
	var kept []string
	for _, line := range strings.Split(strings.TrimSuffix(string(stage[processPortsFile].Data), "\n"), "\n") {
		p := readProcessPorts([]byte(line))
		if len(p) == 0 || len(p[0].runners) == 0 {
			kept = append(kept, line)
			continue
		}
		fields := []string{p[0].name, p[0].format, p[0].dir, "no"}
		for _, rel := range p[0].runners {
			if path.Ext(rel) == ".go" {
				fields = append(fields, rel)
			} else {
				delete(stage, rel)
				delete(stage, runnerLanguages[path.Ext(rel)].driver)
			}
		}
		kept = append(kept, strings.Join(fields, " "))
	}
	stage[processPortsFile] = &fstest.MapFile{Data: []byte(strings.Join(kept, "\n") + "\n")}
	lines := readProcessPorts(stage[processPortsFile].Data)
	if len(lines) == 0 || lines[0].name != "sensor" {
		t.Fatalf("%s does not list the sensor port first", processPortsFile)
	}
	return stage, strings.Join(lines[0].fields, " ")
}

// plantRunner writes a runner into the stage with the content given.
func plantRunner(stage fstest.MapFS, rel, content string) {
	stage[rel] = &fstest.MapFile{Data: []byte(content)}
}

// TestProcessPortProblemsRefuseEachPlantedDefect plants one defect per case
// in a staged copy and requires exactly one problem holding the words of its
// own reason; a plant marked control is a near miss the gate accepts.
func TestProcessPortProblemsRefuseEachPlantedDefect(t *testing.T) {
	const (
		goRunner = "internal/ingest/obsrecords/conformance_test.go"
		suite    = "testdata/ports/sensor/cases.json"
		tsRunner = "clients/typescript/test/sensor.test.ts"
		tsDriver = "clients/typescript/test/run.ts"
	)
	clean, sensorLine := stageGoOnly(t)
	if problems := processPortProblems(clean); len(problems) != 0 {
		t.Fatalf("the staged copy is refused before any plant: %q", problems)
	}
	sensorFormat := strings.Fields(sensorLine)[1]
	if !strings.HasSuffix(sensorLine, " testdata/ports/sensor no "+goRunner) {
		t.Fatalf("the first line %q is not the unpublished sensor port with its Go runner, which the plants edit", sensorLine)
	}
	published := strings.Replace(sensorLine, " no ", " yes ", 1)
	for name, c := range map[string]struct {
		plant func(fstest.MapFS)
		want  string
	}{
		"the suite directory is absent": {func(s fstest.MapFS) {
			removeUnder(s, "testdata/ports/sensor")
		}, "suite testdata/ports/sensor/cases.json is absent"},
		"a runner does not name its suite": {func(s fstest.MapFS) {
			plantRunner(s, goRunner, strings.ReplaceAll(string(s[goRunner].Data), "testdata/ports/sensor/", "testdata/ports/other/"))
		}, "does not name its suite testdata/ports/sensor"},
		"a runner is absent": {func(s fstest.MapFS) {
			delete(s, goRunner)
		}, "runner internal/ingest/obsrecords/conformance_test.go is absent"},
		"a runner is of no known language": {func(s fstest.MapFS) {
			replaceIn(t, s, processPortsFile, sensorLine, sensorLine+" scripts/sensor.rb")
			plantRunner(s, "scripts/sensor.rb", "testdata/ports/sensor/cases.json\n")
		}, "runner scripts/sensor.rb is of no language the gate knows"},
		"published with one runner": {func(s fstest.MapFS) {
			replaceIn(t, s, processPortsFile, sensorLine, published)
		}, "published with runners in 1 language(s)"},
		"published with two runners of one language": {func(s fstest.MapFS) {
			replaceIn(t, s, processPortsFile, sensorLine, published+" internal/other/sensor_test.go")
			plantRunner(s, "internal/other/sensor_test.go", goRunnerNaming("../../testdata/ports/sensor/cases.json"))
		}, "published with runners in 1 language(s)"},
		"a second runner that does not name the suite": {func(s fstest.MapFS) {
			replaceIn(t, s, processPortsFile, sensorLine, sensorLine+" "+tsRunner)
			plantRunner(s, tsRunner, "const cases = 'testdata/ports/other/cases.json';\n")
			plantRunner(s, tsDriver, "// runs every *.test.ts beside it\n")
		}, "runner clients/typescript/test/sensor.test.ts does not name its suite"},
		"a rule has no negative control": {func(s fstest.MapFS) {
			dropControls(t, s, suite)
		}, "0 negative control(s)"},
		"the suite is of another port": {func(s fstest.MapFS) {
			replaceIn(t, s, suite, `"port": "sensor"`, `"port": "detector"`)
		}, `is of port "detector"`},
		"the suite is in another format": {func(s fstest.MapFS) {
			replaceIn(t, s, suite, `"format": "0.1"`, `"format": "0.2"`)
		}, `in format "0.2"`},
		"a line lacks its runner": {func(s fstest.MapFS) {
			replaceIn(t, s, processPortsFile, sensorLine, strings.TrimSuffix(sensorLine, " "+goRunner))
		}, "4 field(s), want 5 or more"},
		"published is neither yes nor no": {func(s fstest.MapFS) {
			replaceIn(t, s, processPortsFile, sensorLine, strings.Replace(sensorLine, " no ", " maybe ", 1))
		}, `published is "maybe"`},
		"the format is not on the versions page": {func(s fstest.MapFS) {
			replaceIn(t, s, processPortsFile, sensorLine, strings.Replace(sensorLine, "observe.v1alpha1", "observe.v1alpha9", 1))
		}, ".observe.v1alpha9 is not a format"},
		"the format is the member a row names, not a kind it holds": {func(s fstest.MapFS) {
			replaceIn(t, s, processPortsFile, sensorLine, strings.Replace(sensorLine, sensorFormat, "kind", 1))
		}, "format kind is not a format"},
		"the format is a version member a row names": {func(s fstest.MapFS) {
			replaceIn(t, s, processPortsFile, sensorLine, strings.Replace(sensorLine, sensorFormat, "version", 1))
		}, "format version is not a format"},
		"the format is a version number a row holds": {func(s fstest.MapFS) {
			replaceIn(t, s, processPortsFile, sensorLine, strings.Replace(sensorLine, sensorFormat, "3.0", 1))
		}, "format 3.0 is not a format"},
		"the format is a kind no row holds": {func(s fstest.MapFS) {
			replaceIn(t, s, processPortsFile, sensorLine, strings.Replace(sensorLine, sensorFormat, "trust-roster/v1alpha9", 1))
		}, "trust-roster/v1alpha9 is not a format"},
		"the directory is outside testdata/ports": {func(s fstest.MapFS) {
			replaceIn(t, s, processPortsFile, sensorLine, strings.Replace(sensorLine, "testdata/ports/sensor", "testdata/sensor", 1))
			s["testdata/sensor/cases.json"] = s[suite]
			plantRunner(s, goRunner, goRunnerNaming("../../../testdata/sensor/cases.json"))
		}, "directory testdata/sensor is not one of testdata/ports"},
		"the directory is an authority port's": {func(s fstest.MapFS) {
			addLine(s, "trust-roster internal/trust.Roster file testdata/ports/sensor trust")
		}, "directory testdata/ports/sensor is listed by scripts/ports.txt too"},
		"a port is listed twice": {func(s fstest.MapFS) {
			s[processPortsFile] = &fstest.MapFile{Data: append(slices.Clone(s[processPortsFile].Data), []byte(sensorLine+"\n")...)}
		}, "is listed twice"},
	} {
		t.Run(name, func(t *testing.T) {
			stage := cloneStage(clean)
			c.plant(stage)
			problems := processPortProblems(stage)
			if len(problems) != 1 || !strings.Contains(problems[0], c.want) {
				t.Errorf("problems %q, want exactly one holding %q", problems, c.want)
			}
		})
	}
	t.Run("control: published with runners in two languages, each naming the suite", func(t *testing.T) {
		stage := cloneStage(clean)
		replaceIn(t, stage, processPortsFile, sensorLine, published+" "+tsRunner)
		plantRunner(stage, tsRunner, "const cases = '../../../testdata/ports/sensor/cases.json';\n")
		plantRunner(stage, tsDriver, "// runs every *.test.ts beside it\n")
		if problems := processPortProblems(stage); len(problems) != 0 {
			t.Errorf("problems %q, want none", problems)
		}
	})
}

// TestUnlistedCaseDirsTakeBothLists: a conformance directory only
// scripts/process-ports.txt lists is listed for the ports gate, and one
// neither list names is refused by it.
func TestUnlistedCaseDirsTakeBothLists(t *testing.T) {
	clean := stagePorts(t)
	if _, ok := clean["testdata/ports/sensor/cases.json"]; !ok {
		t.Fatal("the staged copy holds no sensor suite, so the union is not what is tested")
	}
	if problems := portProblems(clean, stagedGoFiles(clean)); len(problems) != 0 {
		t.Fatalf("a directory only %s lists is refused: %q", processPortsFile, problems)
	}
	stage := cloneStage(clean)
	lines := strings.SplitAfter(string(clean[processPortsFile].Data), "\n")
	var kept []string
	for _, line := range lines {
		if !strings.HasPrefix(line, "sensor ") {
			kept = append(kept, line)
		}
	}
	if len(kept) == len(lines) {
		t.Fatal("the manifest holds no sensor line to drop")
	}
	stage[processPortsFile] = &fstest.MapFile{Data: []byte(strings.Join(kept, ""))}
	problems := portProblems(stage, stagedGoFiles(stage))
	want := "testdata/ports/sensor holds conformance cases and no line of scripts/ports.txt or scripts/process-ports.txt lists it"
	if len(problems) != 1 || problems[0] != want {
		t.Errorf("problems %q, want exactly %q", problems, want)
	}
	delete(stage, processPortsFile)
	if problems := portProblems(stage, stagedGoFiles(stage)); len(problems) == 0 {
		t.Error("the ports gate passed with scripts/process-ports.txt unreadable")
	}
}

func cloneStage(src fstest.MapFS) fstest.MapFS {
	out := fstest.MapFS{}
	for rel, f := range src {
		out[rel] = f
	}
	return out
}

// A row names the kinds of its Written and Read cells, after the Owner cell;
// a row of another width names none.
func TestRowFormatsReadsTheVersionCells(t *testing.T) {
	cases := map[string]struct {
		line string
		want []string
	}{
		"read only":            {"| Batch (`kind`) | `outside-detectors` | — | `detector-batch/v1alpha1` | `experimental` | [x](x.md) |", []string{"detector-batch/v1alpha1"}},
		"written and read":     {"| Lift (`kind`) | `run-stop` | `lift/v1alpha3` | `lift/v1alpha2`, `lift/v1alpha3` | `experimental` | [x](x.md) |", []string{"lift/v1alpha3", "lift/v1alpha2", "lift/v1alpha3"}},
		"the owner is no kind": {"| Batch (`kind`) | `a/b.c` | — | — | `experimental` | [x](x.md) |", nil},
		"five cells":           {"| Batch (`kind`) | — | `detector-batch/v1alpha1` | `experimental` | [x](x.md) |", nil},
		"named in the format":  {"| Export (`example.notes-export`) | `run-supervision` | `0.3` | — | `experimental` | [x](x.md) |", []string{"example.notes-export"}},
	}
	for name, c := range cases {
		if got := rowFormats(c.line); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
