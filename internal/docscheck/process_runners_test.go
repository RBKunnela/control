package docscheck

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"unicode"
	"unicode/utf8"
)

// runnerLanguage is what a runner of one language is held to. A text runner
// is a file directly in dir whose name file accepts, naming its suite in a
// string that strings finds outside comments; driver, when set, is the file
// that runs it and must be in the tree, and inventory, when set, the file
// whose list of required tests counts its cases, which counted reads. A Go
// runner has no dir and is read as Go.
type runnerLanguage struct {
	name, dir, files, driver, inventory string
	file                                func(base string) bool
	strings                             func(src string) []string
	counted                             func(inventory, suite, port string) string
}

// runnerLanguages names each language a runner may be written in by its
// file's extension; a runner of any other extension is refused, since the
// gate could not count its language.
var runnerLanguages = map[string]runnerLanguage{
	".go": {name: "Go"},
	".ts": {
		name: "TypeScript", dir: "clients/typescript/test", files: "clients/typescript/test/<name>.test.ts",
		driver: "clients/typescript/test/run.ts", inventory: "clients/typescript/test/fixtures.ts",
		file: tsTestFile, strings: tsStrings, counted: tsRequiredReads,
	},
	".py": {
		name: "Python", dir: "clients/python/tests", files: "clients/python/tests/test<name>.py",
		file: pyTestFile, strings: pyStrings,
	},
}

// runnerProblems refuses a runner that is absent, of a language the gate
// does not know, that runnerProblem refuses, whose driver the tree lacks or
// whose inventory does not count its suite, and a published port whose
// runners are not of two languages.
func runnerProblems(fsys fs.FS, p processPort) []string {
	var problems []string
	languages := map[string]bool{}
	for _, rel := range p.runners {
		lang, known := runnerLanguages[path.Ext(rel)]
		src, err := fs.ReadFile(fsys, rel)
		var problem string
		switch {
		case err != nil:
			problem = fmt.Sprintf("runner %s is absent: %v", rel, err)
		case !known:
			problem = fmt.Sprintf("runner %s is of no language the gate knows", rel)
		default:
			problem = runnerProblem(rel, src, lang, p.dir)
		}
		if problem == "" && lang.driver != "" {
			if _, err := fs.Stat(fsys, lang.driver); err != nil {
				problem = fmt.Sprintf("runner %s is run by %s, which the tree does not hold: %v", rel, lang.driver, err)
			}
		}
		if problem == "" && lang.inventory != "" {
			problem = inventoryProblem(fsys, rel, lang, p.dir+"/"+processCasesName, p.name)
		}
		if problem != "" {
			problems = append(problems, fmt.Sprintf("port %s: %s", p.name, problem))
			continue
		}
		languages[lang.name] = true
	}
	if p.published == "yes" && len(languages) < 2 {
		problems = append(problems, fmt.Sprintf("port %s is published with runners in %d language(s), want two at least", p.name, len(languages)))
	}
	return problems
}

// runnerProblem says why a runner is not one make quality runs over its
// suite, or returns "". The gate reads a runner and does not run it, so it
// cannot see a test that names the suite and never reads it, or that skips.
func runnerProblem(rel string, src []byte, lang runnerLanguage, dir string) string {
	switch {
	case lang.dir == "":
		return goRunnerProblem(rel, src, dir)
	case path.Dir(rel) != lang.dir || !lang.file(path.Base(rel)):
		return fmt.Sprintf("runner %s is not one of %s, the %s tests make quality runs", rel, lang.files, lang.name)
	case !quotesHold(lang.strings(string(src)), dir+"/"):
		return fmt.Sprintf("runner %s does not name its suite %s in a quoted string outside a comment", rel, dir)
	}
	return ""
}

// inventoryProblem refuses a runner whose suite its language's inventory
// does not count case by case under the port's name. The driver fails a run
// only for a required test that did not pass, so a runner that skips a case
// the inventory does not name would pass.
func inventoryProblem(fsys fs.FS, rel string, lang runnerLanguage, suite, port string) string {
	src, err := fs.ReadFile(fsys, lang.inventory)
	if err != nil {
		return fmt.Sprintf("runner %s is counted by %s, which the tree does not hold: %v", rel, lang.inventory, err)
	}
	if problem := lang.counted(string(src), suite, port); problem != "" {
		return fmt.Sprintf("runner %s is counted by %s, which %s", rel, lang.inventory, problem)
	}
	return ""
}

// tsRequiredReads returns "" when the body of requiredTests in the
// TypeScript fixtures src holds, in code and not in a comment or a string,
//
//	for (const c of portCases(<suite>, "<port>", ...)) names.push(`<port> ${c.rule}/${c.case}`);
//
// with suite named by its path in a string or by a constant src declares as
// that string, and nothing chained after the call; otherwise what it lacks.
// Any other spelling could name fewer tests than the suite holds cases.
func tsRequiredReads(src, suite, port string) string {
	code := tsCode(src)
	masked := tsMasked(code)
	from, to, ok := tsFunctionSpan(masked, "requiredTests")
	if !ok {
		return "holds no function requiredTests"
	}
	loop := regexp.MustCompile(`\bfor\s*\(\s*const\s+([A-Za-z_$][\w$]*)\s+of\s+portCases\(`)
	for _, m := range loop.FindAllStringSubmatchIndex(masked[from:to], -1) {
		open, name := from+m[1]-1, masked[from+m[2]:from+m[3]]
		if tsCountsCases(code, masked, open, name, suite, port) {
			return ""
		}
	}
	return fmt.Sprintf("reads no case of %s in requiredTests as for (const c of portCases(%s, %q, ...)) names.push(`%s ${c.rule}/${c.case}`), "+
		"so the run would not miss a case the runner skips", suite, suite, port, port)
}

// tsCountsCases reports whether the portCases call whose parenthesis opens
// at open reads suite as port, and closes the head of a loop over c whose
// body is names.push of c's test name and nothing else.
func tsCountsCases(code, masked string, open int, c, suite, port string) bool {
	args, closing := tsArguments(masked, open)
	if len(args) < 2 || tsLiteral(code, masked, args[1]) != strconv.Quote(port) {
		return false
	}
	arg := strings.TrimSpace(code[args[0][0]:args[0][1]])
	if regexp.MustCompile(`^[A-Za-z_$][\w$]*$`).MatchString(arg) {
		decl := regexp.MustCompile(`(?m)^(?:export\s+)?const\s+` + regexp.QuoteMeta(arg) + `\s*=\s*(["'][^\n]*?["'])\s*;`).FindStringSubmatchIndex(masked)
		if decl == nil {
			return false
		}
		arg = code[decl[2]:decl[3]]
	} else {
		arg = tsLiteral(code, masked, args[0])
	}
	if len(arg) < 2 || !strings.ContainsRune(`"'`, rune(arg[0])) || arg[1:len(arg)-1] != suite {
		return false
	}
	tail := regexp.MustCompile("^\\s*\\)\\s*names\\.push\\(\\s*(`[^`]*`)\\s*\\)\\s*;").FindStringSubmatchIndex(masked[closing+1:])
	want := "`" + port + " ${" + c + ".rule}/${" + c + ".case}`"
	return tail != nil && code[closing+1+tail[2]:closing+1+tail[3]] == want
}

// tsArguments returns the span of each argument of the call whose
// parenthesis opens at open in masked, and the index of the one closing it.
func tsArguments(masked string, open int) ([][2]int, int) {
	var args [][2]int
	depth, start := 0, open+1
	for i := open; i < len(masked); i++ {
		switch masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth == 0 {
				return append(args, [2]int{start, i}), i
			}
		case ',':
			if depth == 1 {
				args, start = append(args, [2]int{start, i}), i+1
			}
		}
	}
	return nil, len(masked)
}

// tsLiteral is the argument at span as code spells it when it is one string
// literal and nothing else, and "" otherwise.
func tsLiteral(code, masked string, span [2]int) string {
	text := strings.TrimSpace(masked[span[0]:span[1]])
	if len(text) < 2 || !strings.ContainsRune(`"'`, rune(text[0])) || text[len(text)-1] != text[0] ||
		strings.ContainsRune(text[1:len(text)-1], rune(text[0])) {
		return ""
	}
	return strings.TrimSpace(code[span[0]:span[1]])
}

// tsMasked is code with every byte inside a string or template literal,
// its quotes left standing, written as an underscore, so no text in one is
// read as code and every index still names the same byte of code.
func tsMasked(code string) string {
	out := []byte(code)
	for i := 0; i < len(code); i++ {
		if strings.IndexByte("'\"`", code[i]) < 0 {
			continue
		}
		_, end := quotedFrom(code, i+1, code[i:i+1], code[i] != '`')
		for k := i + 1; k < end && k < len(out); k++ {
			out[k] = '_'
		}
		i = end
	}
	return string(out)
}

// tsCode is src with each // and /* */ comment outside a string blanked,
// its line breaks kept, and every string as it stands.
func tsCode(src string) string {
	out := []byte(src)
	blank := func(from, to int) {
		for k := from; k <= to && k < len(out); k++ {
			if out[k] != '\n' {
				out[k] = ' '
			}
		}
	}
	for i := 0; i < len(src); i++ {
		switch {
		case strings.HasPrefix(src[i:], "//"):
			end := lastOf(src, i+2, "\n")
			blank(i, end)
			i = end
		case strings.HasPrefix(src[i:], "/*"):
			end := lastOf(src, i+2, "*/")
			blank(i, end)
			i = end
		case strings.IndexByte("'\"`", src[i]) >= 0:
			_, i = quotedFrom(src, i+1, src[i:i+1], src[i] != '`')
		}
	}
	return string(out)
}

// tsFunctionSpan returns where the text between the braces of the
// top-level function name declares in code starts and ends, strings skipped
// as braces are counted.
func tsFunctionSpan(code, name string) (int, int, bool) {
	loc := regexp.MustCompile(`(?m)^(?:export\s+)?function\s+` + regexp.QuoteMeta(name) + `\s*\(`).FindStringIndex(code)
	if loc == nil {
		return 0, 0, false
	}
	open := strings.Index(code[loc[1]:], "{")
	if open < 0 {
		return 0, 0, false
	}
	start, depth := loc[1]+open, 0
	for i := start; i < len(code); i++ {
		switch c := code[i]; {
		case strings.IndexByte("'\"`", c) >= 0:
			_, i = quotedFrom(code, i+1, code[i:i+1], c != '`')
		case c == '{':
			depth++
		case c == '}':
			if depth--; depth == 0 {
				return start + 1, i, true
			}
		}
	}
	return 0, 0, false
}

// goRunnerProblem refuses a Go runner go test does not build on every
// platform, that holds no test function go test runs, or that names the
// suite's directory in no string literal.
func goRunnerProblem(rel string, src []byte, dir string) string {
	if !strings.HasSuffix(rel, "_test.go") {
		return fmt.Sprintf("runner %s is not named *_test.go, so go test does not build it", rel)
	}
	file, err := parser.ParseFile(token.NewFileSet(), rel, src, parser.ParseComments|parser.SkipObjectResolution)
	switch {
	case err != nil:
		return fmt.Sprintf("runner %s does not parse as Go: %v", rel, err)
	case buildConstrained(file):
		return fmt.Sprintf("runner %s carries a build constraint, so go test may leave it out", rel)
	case !importsTesting(file):
		return fmt.Sprintf("runner %s does not import \"testing\" under the name testing", rel)
	case !holdsTestFunc(file):
		return fmt.Sprintf("runner %s holds no top-level func TestXxx(t *testing.T)", rel)
	case !literalNames(file, dir+"/"):
		return fmt.Sprintf("runner %s does not name its suite %s in a string literal", rel, dir)
	}
	return ""
}

// buildConstrained reports a //go:build or +build line comment anywhere in
// file; one outside the header constrains nothing and is refused all the same.
func buildConstrained(file *ast.File) bool {
	for _, group := range file.Comments {
		for _, c := range group.List {
			text, line := strings.CutPrefix(c.Text, "//")
			if line && (strings.HasPrefix(text, "go:build") || strings.HasPrefix(strings.TrimSpace(text), "+build")) {
				return true
			}
		}
	}
	return false
}

// importsTesting reports that the name testing is bound to the standard
// testing package and to nothing else; an unnamed import is taken to bind the
// last element of its path.
func importsTesting(file *ast.File) bool {
	bound := false
	for _, imp := range file.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		name := path.Base(p)
		if imp.Name != nil {
			name = imp.Name.Name
		}
		if name != "testing" {
			continue
		}
		if err != nil || p != "testing" {
			return false
		}
		bound = true
	}
	return bound
}

// holdsTestFunc reports a top-level function go test runs as a test: named
// Test and then an upper-case letter or a digit, taking one *testing.T and
// returning nothing.
func holdsTestFunc(file *ast.File) bool {
	for _, decl := range file.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Recv != nil || fd.Type.Results != nil || !goTestName(fd.Name.Name) {
			continue
		}
		if params := fd.Type.Params.List; len(params) == 1 && len(params[0].Names) <= 1 && testingT(params[0].Type) {
			return true
		}
	}
	return false
}

func goTestName(name string) bool {
	rest, ok := strings.CutPrefix(name, "Test")
	if !ok || rest == "" {
		return false
	}
	r, _ := utf8.DecodeRuneInString(rest)
	return unicode.IsUpper(r) || unicode.IsDigit(r)
}

func testingT(expr ast.Expr) bool {
	star, ok := expr.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "testing" && sel.Sel.Name == "T"
}

// literalNames reports a string literal of file whose value holds want.
func literalNames(file *ast.File, want string) bool {
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if v, err := strconv.Unquote(lit.Value); err == nil && strings.Contains(v, want) {
				found = true
			}
		}
		return !found
	})
	return found
}

// tsTestFile accepts the names test/run.ts collects: those ending .test.ts.
func tsTestFile(base string) bool { return strings.HasSuffix(base, ".test.ts") }

// pyTestFile accepts the names unittest discovery imports by its default
// pattern test*.py: a module name of letters, digits and underscores.
func pyTestFile(base string) bool {
	stem, ok := strings.CutSuffix(base, ".py")
	if !ok || !strings.HasPrefix(stem, "test") {
		return false
	}
	for _, r := range stem {
		if r != '_' && ('a' > r || r > 'z') && ('A' > r || r > 'Z') && ('0' > r || r > '9') {
			return false
		}
	}
	return true
}

// tsStrings returns the strings src quotes in ', " or ` outside its //
// line comments and /* */ block comments.
func tsStrings(src string) []string {
	var out []string
	for i := 0; i < len(src); i++ {
		switch {
		case strings.HasPrefix(src[i:], "//"):
			i = lastOf(src, i+2, "\n")
		case strings.HasPrefix(src[i:], "/*"):
			i = lastOf(src, i+2, "*/")
		case strings.IndexByte("'\"`", src[i]) >= 0:
			var s string
			s, i = quotedFrom(src, i+1, src[i:i+1], src[i] != '`')
			out = append(out, s)
		}
	}
	return out
}

// pyStrings returns the strings src quotes in ' or " outside its # comments,
// leaving out every triple-quoted string, docstrings among them.
func pyStrings(src string) []string {
	var out []string
	for i := 0; i < len(src); i++ {
		switch {
		case src[i] == '#':
			i = lastOf(src, i+1, "\n")
		case strings.HasPrefix(src[i:], `"""`) || strings.HasPrefix(src[i:], "'''"):
			_, i = quotedFrom(src, i+3, src[i:i+3], false)
		case src[i] == '\'' || src[i] == '"':
			var s string
			s, i = quotedFrom(src, i+1, src[i:i+1], true)
			out = append(out, s)
		}
	}
	return out
}

// lastOf returns the index of the last byte of the first end in src at or
// after from, or len(src) when there is none.
func lastOf(src string, from int, end string) int {
	if n := strings.Index(src[from:], end); n >= 0 {
		return from + n + len(end) - 1
	}
	return len(src)
}

// quotedFrom returns the body of the string that starts at from and closes
// with quote, skipping escaped bytes, and the index of its last byte; a
// one-line string also ends at a newline.
func quotedFrom(src string, from int, quote string, oneLine bool) (string, int) {
	for j := from; j < len(src); j++ {
		switch {
		case src[j] == '\\':
			j++
		case strings.HasPrefix(src[j:], quote):
			return src[from:j], j + len(quote) - 1
		case oneLine && src[j] == '\n':
			return src[from:j], j
		}
	}
	return src[from:], len(src)
}

func quotesHold(values []string, want string) bool {
	for _, v := range values {
		if strings.Contains(v, want) {
			return true
		}
	}
	return false
}

// goRunnerNaming is the smallest Go runner the gate accepts: a test
// function and the suite's path in a string literal.
func goRunnerNaming(suite string) string {
	return "package planted\n\nimport \"testing\"\n\nconst suite = " + strconv.Quote(suite) + "\n\nfunc TestSuite(t *testing.T) { t.Log(suite) }\n"
}

// TestTypeScriptRunnersAreCountedByTheRun adds a TypeScript runner of the
// sensor suite to the unpublished sensor line of a staged copy and edits the
// fixtures whose requiredTests test/run.ts counts, requiring exactly one
// problem holding the words of its reason; a plant with no reason is an
// inventory the gate accepts.
func TestTypeScriptRunnersAreCountedByTheRun(t *testing.T) {
	const (
		tsRunner = "clients/typescript/test/sensor.test.ts"
		fixtures = "clients/typescript/test/fixtures.ts"
		reads    = "portCases(SENSOR_SUITE, \"sensor\""
		required = "export function requiredTests("
		notRead  = "clients/typescript/test/fixtures.ts, which reads no case of testdata/ports/sensor/cases.json in requiredTests"
		call     = "portCases(SENSOR_SUITE, \"sensor\", SENSOR_KEYS, new Set([\"records\"]))"
		push     = "names.push(`sensor ${c.rule}/${c.case}`);"
		loop     = "for (const c of " + call + ") " + push
	)
	clean, sensorLine := stageGoOnly(t)
	if _, ok := clean[fixtures]; !ok {
		t.Fatalf("the staged copy holds no %s, so no plant edits what the gate reads", fixtures)
	}
	for name, c := range map[string]struct {
		edits       [][2]string
		noInventory bool
		want        string
	}{
		"the suite is not read by requiredTests": {edits: [][2]string{{reads, "portCases(NOTIFIER_SUITE, \"sensor\""}}, want: notRead},
		"the suite is read in a comment alone":   {edits: [][2]string{{"for (const c of " + reads, "// for (const c of " + reads}}, want: notRead},
		"the suite is read in a block comment":   {edits: [][2]string{{reads, "/* " + reads + ", */ portCases(NOTIFIER_SUITE, \"sensor\""}}, want: notRead},
		"the suite's constant names another suite": {edits: [][2]string{{
			`SENSOR_SUITE = "testdata/ports/sensor/cases.json"`, `SENSOR_SUITE = "testdata/ports/sensors/cases.json"`,
		}}, want: notRead},
		"the suite is read outside requiredTests": {edits: [][2]string{
			{reads, "portCases(NOTIFIER_SUITE, \"sensor\""},
			{required, "export function sensorOnly(): void {\n  " + reads + ", SENSOR_KEYS);\n}\n\n" + required},
		}, want: notRead},
		"the fixtures hold no requiredTests": {edits: [][2]string{{required, "export function requiredNames("}},
			want: "clients/typescript/test/fixtures.ts, which holds no function requiredTests"},
		"the tree holds no fixtures": {noInventory: true,
			want: "is counted by clients/typescript/test/fixtures.ts, which the tree does not hold"},
		"the cases filtered after the call":  {edits: [][2]string{{call, call + ".filter((c) => c.control === true)"}}, want: notRead},
		"the cases sliced after the call":    {edits: [][2]string{{call, call + ".slice(1)"}}, want: notRead},
		"the call's result discarded":        {edits: [][2]string{{loop, call + ";\n  for (const c of [] as PortCase[]) names.push(`sensor ${c.rule}/${c.case}`);"}}, want: notRead},
		"the statement inside a string":      {edits: [][2]string{{loop, "const unused = '" + loop + "';"}}, want: notRead},
		"the call inside a template literal": {edits: [][2]string{{loop, "names.push(`${(() => { " + loop + " return \"\"; })()}`);"}}, want: notRead},
		"a name that is not the case's":      {edits: [][2]string{{push, "names.push(`sensor ${c.rule}`);"}}, want: notRead},
		"the case named under another port":  {edits: [][2]string{{push, "names.push(`notifier ${c.rule}/${c.case}`);"}}, want: notRead},
		"the suite read under another port":  {edits: [][2]string{{reads, "portCases(SENSOR_SUITE, \"sensors\""}}, want: notRead},
		"the constant declared in a template first": {edits: [][2]string{{
			`export const SENSOR_SUITE = "testdata/ports/sensor/cases.json";`,
			"const unused = `\nconst SENSOR_SUITE = \"testdata/ports/sensor/cases.json\";\n`;\nexport const SENSOR_SUITE = \"testdata/ports/sensors/cases.json\";",
		}}, want: notRead},
		"control: the suite named by its path":         {edits: [][2]string{{reads, "portCases(\"testdata/ports/sensor/cases.json\", \"sensor\""}}},
		"control: the statement over several lines":    {edits: [][2]string{{loop, "for (\n    const c of portCases(\n      SENSOR_SUITE, \"sensor\", SENSOR_KEYS, new Set([\"records\"]),\n    )\n  )\n    names.push(`sensor ${c.rule}/${c.case}`) ;"}}},
		"control: the fixtures as the tree holds them": {},
	} {
		t.Run(name, func(t *testing.T) {
			stage := cloneStage(clean)
			stage["clients/typescript/test/run.ts"] = &fstest.MapFile{Data: []byte("// runs every *.test.ts beside it\n")}
			replaceIn(t, stage, processPortsFile, sensorLine, sensorLine+" "+tsRunner)
			stage[tsRunner] = &fstest.MapFile{Data: []byte("const cases = 'testdata/ports/sensor/cases.json';\n")}
			for _, e := range c.edits {
				replaceIn(t, stage, fixtures, e[0], e[1])
			}
			if c.noInventory {
				delete(stage, fixtures)
			}
			problems := processPortProblems(stage)
			switch {
			case c.want == "" && len(problems) != 0:
				t.Errorf("problems %q, want none", problems)
			case c.want != "" && (len(problems) != 1 || !strings.Contains(problems[0], c.want)):
				t.Errorf("problems %q, want exactly one holding %q", problems, c.want)
			}
		})
	}
}

// TestRunnerProblemsRefuseEachPlantedRunner adds one runner per case to the
// unpublished sensor line of a staged copy, or replaces its Go runner, and
// requires exactly one problem holding the words of its reason; a plant with
// no reason is a runner the gate accepts. Every stage holds the TypeScript
// driver unless the case says it does not.
func TestRunnerProblemsRefuseEachPlantedRunner(t *testing.T) {
	const (
		goRunner = "internal/ingest/obsrecords/conformance_test.go"
		suite    = "../../../testdata/ports/sensor/cases.json"
		suiteTS  = "'" + suite + "'"
		tsRunner = "clients/typescript/test/sensor.test.ts"
		pyRunner = "clients/python/tests/test_sensor.py"
		testFunc = "\n\nimport \"testing\"\n\nfunc TestSuite(t *testing.T) {}\n"
		noFunc   = "holds no top-level func TestXxx"
		tsNot    = "is not one of clients/typescript/test/<name>.test.ts"
		pyNot    = "is not one of clients/python/tests/test<name>.py"
		inCode   = "in a quoted string outside a comment"
	)
	goWith := func(old, repl string) string { return strings.Replace(goRunnerNaming(suite), old, repl, 1) }
	clean, sensorLine := stageGoOnly(t)
	for name, c := range map[string]struct {
		rel, content, want string
		noDriver           bool
	}{
		"a Go runner that is a comment":                       {rel: goRunner, content: "package obsrecords_test\n\nimport \"testing\"\n\n// testdata/ports/sensor/\n", want: noFunc},
		"a Go runner naming the suite in a comment":           {rel: goRunner, content: "package obsrecords_test" + testFunc + "// \"testdata/ports/sensor/cases.json\"\n", want: "in a string literal"},
		"a Go runner with no test function":                   {rel: goRunner, content: goWith("func TestSuite(t *testing.T) { t.Log(suite) }", "var _ = testing.Short"), want: noFunc},
		"a Go test function of a benchmark":                   {rel: goRunner, content: goWith("t *testing.T", "t *testing.B"), want: noFunc},
		"a Go function go test does not run":                  {rel: goRunner, content: goWith("TestSuite", "Testsuite"), want: noFunc},
		"a Go function named Test alone":                      {rel: goRunner, content: goWith("TestSuite", "Test"), want: noFunc},
		"a Go function named Test and an underscore":          {rel: goRunner, content: goWith("TestSuite", "Test_suite"), want: noFunc},
		"a Go method named TestSuite":                         {rel: goRunner, content: goWith("func TestSuite(", "type s struct{}\n\nfunc (s) TestSuite("), want: noFunc},
		"a Go test function with a result":                    {rel: goRunner, content: goWith("(t *testing.T) { t.Log(suite) }", "(t *testing.T) error { t.Log(suite); return nil }"), want: noFunc},
		"a Go test function with two parameters in one field": {rel: goRunner, content: goWith("t *testing.T", "t, u *testing.T"), want: noFunc},
		"a Go runner that does not parse":                     {rel: goRunner, content: "package obsrecords_test\n\nfunc TestSuite(t *testing.T) {\n", want: "does not parse as Go"},
		"a Go runner with a go:build line":                    {rel: goRunner, content: "//go:build linux\n\n" + goRunnerNaming(suite), want: "carries a build constraint"},
		"a Go runner with a +build line":                      {rel: goRunner, content: "// +build linux\n\n" + goRunnerNaming(suite), want: "carries a build constraint"},
		"a Go runner not named _test.go":                      {rel: "internal/ingest/obsrecords/conformance.go", content: goRunnerNaming(suite), want: "is not named *_test.go"},
		"a Go runner naming another package testing":          {rel: goRunner, content: goWith(`import "testing"`, `import testing "net/http"`), want: `does not import "testing"`},
		"a Go runner that does not import testing":            {rel: goRunner, content: goWith(`import "testing"`, `import "fmt"`), want: `does not import "testing"`},
		"a Go runner importing testing and another as it":     {rel: goRunner, content: goWith(`import "testing"`, "import (\n\t\"testing\"\n\ttesting \"net/http\"\n)"), want: `does not import "testing"`},
		"a TypeScript runner outside its tree":                {rel: "clients/typescript/src/sensor.test.ts", content: "const cases = " + suiteTS + ";\n", want: tsNot},
		"a TypeScript runner below its tree":                  {rel: "clients/typescript/test/port/sensor.test.ts", content: "const cases = " + suiteTS + ";\n", want: tsNot},
		"a TypeScript runner not ending .test.ts":             {rel: "clients/typescript/test/sensor.ts", content: "const cases = " + suiteTS + ";\n", want: tsNot},
		"a TypeScript runner with no run.ts in the tree":      {rel: tsRunner, content: "const cases = " + suiteTS + ";\n", want: "run by clients/typescript/test/run.ts", noDriver: true},
		"a TypeScript runner naming it in a line comment":     {rel: tsRunner, content: "// const cases = " + suiteTS + ";\n", want: inCode},
		"a TypeScript runner naming it after code":            {rel: tsRunner, content: "run(); // " + suiteTS + "\n", want: inCode},
		"a TypeScript runner naming it in a starred block":    {rel: tsRunner, content: "/**\n * " + suiteTS + "\n */\n", want: inCode},
		"a TypeScript runner naming it in a plain block":      {rel: tsRunner, content: "/*\n  const cases = " + suiteTS + ";\n*/\n", want: inCode},
		"a TypeScript runner naming it in a trailing block":   {rel: tsRunner, content: "run(); /* " + suiteTS + " */\n", want: inCode},
		"a Python runner outside its tree":                    {rel: "clients/python/src/test_sensor.py", content: "CASES = " + suiteTS + "\n", want: pyNot},
		"a Python runner named sensor.py":                     {rel: "clients/python/tests/sensor.py", content: "CASES = " + suiteTS + "\n", want: pyNot},
		"a Python runner whose name is no module name":        {rel: "clients/python/tests/test-sensor.py", content: "CASES = " + suiteTS + "\n", want: pyNot},
		"a Python runner naming it in a comment":              {rel: pyRunner, content: "# CASES = " + suiteTS + "\n", want: inCode},
		"a Python runner naming it in a docstring":            {rel: pyRunner, content: "\"\"\"" + suite + "\"\"\"\n", want: inCode},
		"a Python runner naming it in a triple-quoted string": {rel: pyRunner, content: "X = 1\n'''\nsee " + suiteTS + "\n'''\n", want: inCode},
		"control: a Go runner":                                {rel: goRunner, content: goRunnerNaming(suite)},
		"control: a Go test name starting with a digit":       {rel: goRunner, content: goWith("TestSuite", "Test1Suite")},
		"control: a Go runner naming testing testing":         {rel: goRunner, content: goWith(`import "testing"`, `import testing "testing"`)},
		"control: a TypeScript runner":                        {rel: tsRunner, content: "const cases = new URL(" + suiteTS + ", import.meta.url); // the suite\n"},
		"control: a TypeScript string after a closed block":   {rel: tsRunner, content: "/* the suite */ const cases = " + suiteTS + ";\n"},
		"control: a TypeScript string after a URL string":     {rel: tsRunner, content: "const home = 'https://example.org/'; const cases = " + suiteTS + ";\n"},
		"control: a Python runner":                            {rel: pyRunner, content: "CASES = ROOT / \"testdata/ports/sensor/cases.json\"  # the suite\n"},
		"control: a Python string after one holding #":        {rel: pyRunner, content: "TAG = '#1'; CASES = " + suiteTS + "\n"},
	} {
		t.Run(name, func(t *testing.T) {
			stage := cloneStage(clean)
			if !c.noDriver {
				stage["clients/typescript/test/run.ts"] = &fstest.MapFile{Data: []byte("// runs every *.test.ts beside it\n")}
			}
			if c.rel != goRunner {
				replaceIn(t, stage, processPortsFile, sensorLine, sensorLine+" "+c.rel)
			}
			stage[c.rel] = &fstest.MapFile{Data: []byte(c.content)}
			problems := processPortProblems(stage)
			switch {
			case c.want == "" && len(problems) != 0:
				t.Errorf("problems %q, want none", problems)
			case c.want != "" && (len(problems) != 1 || !strings.Contains(problems[0], c.want)):
				t.Errorf("problems %q, want exactly one holding %q", problems, c.want)
			}
		})
	}
}
