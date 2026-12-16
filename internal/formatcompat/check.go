package formatcompat

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Reader is how one format's fixtures are read, and what may stand in for a
// refusal that does not quote the token it refuses.
type Reader struct {
	// Read reads the fixture at path as the format's own reader does.
	Read func(path string) error
	// Sentinels holds, per refusal case, an error the reader wraps for that
	// refusal and not for bytes it cannot parse at all.
	Sentinels map[string]error
	// Member is the member that carries the version or kind, which a major,
	// version or kind refusal may name in place of the value where bytes the
	// reader cannot parse never get it named.
	Member string
	// NoTwin holds, per case, why no refuse- fixture of the case can differ
	// from a read- fixture in its planted token alone. Its refusal must wrap
	// the case's sentinel.
	NoTwin map[string]string
	// Nameless holds, per case, why the reader's refusal names nothing of
	// what it refuses. Its twin alone then shows what was refused.
	Nameless map[string]string
}

// garbage stands in for every file of a fixture when a stand-in is judged:
// bytes no reader parses, then documents of no format. A case with no twin
// rests on its stand-in alone, so its stand-in must miss every shape.
var garbage = []string{"{not json\n", "{}\n", "{\"x\":1}\n"}

// The refusal cases a refuse- fixture may be: refuse-<case>-<what>, where
// what is the version, kind token, key or other form the refusal names. A
// form is another format in the file's place, the refusal of a format that
// has no keys.
var refuseCases = []string{"major", "version", "kind", "retired", "key", "form"}

var (
	numberRE    = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)
	kindTokenRE = regexp.MustCompile(`^v[0-9]+((alpha|beta)[0-9]+)?$`)
	wordRE      = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)
	payloadRE   = regexp.MustCompile(`"payload":"([A-Za-z0-9+/=]*)"`)
	sigRE       = regexp.MustCompile(`"sig":"[A-Za-z0-9+/=]*"`)
)

// fixture is one entry of a format's directory, as its name reads. A read-
// fixture of a file several versions describe at once, such as an input and
// its convention, names each, joined by "+".
type fixture struct {
	file   string
	read   bool
	tokens []string
	// refusal and names: the case of a refuse- fixture and what its
	// refusal must name.
	refusal, names string
}

// parseFixture reads an entry's name. A file's extension is left out; a
// directory has none.
func parseFixture(name string, dir bool) (fixture, bool) {
	base := name
	if !dir {
		i := strings.LastIndex(name, ".")
		if i <= 0 {
			return fixture{}, false
		}
		base = name[:i]
	}
	f := fixture{file: name}
	switch {
	case base == "read":
		f.read, f.tokens = true, []string{""}
		return f, true
	case strings.HasPrefix(base, "read-"):
		f.read, f.tokens = true, strings.Split(strings.TrimPrefix(base, "read-"), "+")
		return f, !slices.Contains(f.tokens, "")
	case strings.HasPrefix(base, "refuse-"):
		c, what, ok := strings.Cut(strings.TrimPrefix(base, "refuse-"), "-")
		f.refusal, f.names = c, what
		return f, ok && what != "" && slices.Contains(refuseCases, c)
	}
	return fixture{}, false
}

// Run reads every fixture of the directory dir with r, each staged under a
// neutral name. It returns what is wrong with each outcome and how many
// fixtures it read or saw refused.
func Run(dir string, r Reader) ([]string, int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []string{err.Error()}, 0
	}
	var problems []string
	var all []fixture
	for _, e := range entries {
		fx, ok := parseFixture(e.Name(), e.IsDir())
		if !ok {
			problems = append(problems, e.Name()+" is not a fixture name")
			continue
		}
		all = append(all, fx)
	}
	problems = append(problems, exemptionProblems(r, all)...)
	ran := 0
	stoodIn := map[string]bool{}
	for _, fx := range all {
		p, done, named := fixtureProblems(dir, r, fx, all)
		for _, s := range p {
			problems = append(problems, fx.file+": "+s)
		}
		if done {
			ran++
		}
		if !fx.read && !named {
			stoodIn[fx.refusal] = true
		}
	}
	for _, c := range slices.Sorted(maps.Keys(r.Sentinels)) {
		if _, noTwin := r.NoTwin[c]; !noTwin && !stoodIn[c] {
			problems = append(problems, fmt.Sprintf("every %s refusal names its token; drop the case's sentinel", c))
		}
	}
	return problems, ran
}

// exemptionProblems refuses a sentinel, NoTwin or nameless reason that no
// refuse- fixture of its case uses, and a reason that says nothing.
func exemptionProblems(r Reader, all []fixture) []string {
	cases := map[string]bool{}
	for _, fx := range all {
		if !fx.read {
			cases[fx.refusal] = true
		}
	}
	var problems []string
	for what, keys := range map[string][]string{
		"sentinel": slices.Collect(maps.Keys(r.Sentinels)),
		"NoTwin":   slices.Collect(maps.Keys(r.NoTwin)),
		"nameless": slices.Collect(maps.Keys(r.Nameless)),
	} {
		for _, c := range keys {
			if !cases[c] {
				problems = append(problems, fmt.Sprintf("a %s for %q, a case no refuse- fixture is", what, c))
			}
		}
	}
	for c, why := range r.NoTwin {
		if strings.TrimSpace(why) == "" {
			problems = append(problems, fmt.Sprintf("the NoTwin reason for %q is empty", c))
		}
	}
	for c, why := range r.Nameless {
		if strings.TrimSpace(why) == "" {
			problems = append(problems, fmt.Sprintf("the nameless reason for %q is empty", c))
		}
	}
	slices.Sort(problems)
	return problems
}

// fixtureProblems reads one fixture and says what is wrong with the outcome,
// whether the reader answered at all, and whether a refusal named its token.
func fixtureProblems(dir string, r Reader, fx fixture, all []fixture) ([]string, bool, bool) {
	got, serr := readStaged(r.Read, filepath.Join(dir, fx.file), "")
	switch {
	case serr != nil:
		return []string{serr.Error()}, false, false
	case fx.read && got.err != nil:
		return []string{fmt.Sprintf("is refused: %s", got.text)}, true, false
	case fx.read:
		return heldProblems(dir, fx), true, false
	case got.err == nil:
		return []string{"is read, and its reader must refuse it"}, true, false
	case errors.Is(got.err, fs.ErrNotExist):
		return []string{fmt.Sprintf("is refused as a file that is not there: %s", got.text)}, false, false
	}
	var problems []string
	for _, p := range []string{plantedProblem(fx, all), twinProblem(dir, r, fx, all), namingProblem(dir, r, fx, got)} {
		if p != "" {
			problems = append(problems, p)
		}
	}
	return problems, true, namedBy(fx, got.text)
}

// heldProblems holds a read- fixture to its name: it holds something to
// read, and names each version or kind it is read for, so an empty or a
// mislabelled fixture is no read of what its name says.
func heldProblems(dir string, fx fixture) []string {
	tree, err := treeOf(filepath.Join(dir, fx.file))
	if err != nil {
		return []string{err.Error()}
	}
	held := slices.Collect(maps.Values(tree))
	var problems []string
	if !slices.ContainsFunc(held, func(s string) bool { return strings.TrimSpace(s) != "" }) {
		problems = append(problems, "holds nothing to read")
	}
	for _, tok := range fx.tokens {
		if tok != "" && !slices.ContainsFunc(held, func(s string) bool { return names(s, tok) }) {
			problems = append(problems, fmt.Sprintf("names no %q, which its name says it is read for", tok))
		}
	}
	return problems
}

// namedBy says whether a refusal's text names the token fx plants. A form is
// a format's name, which a refusal may spell in capitals.
func namedBy(fx fixture, text string) bool {
	return names(text, fx.names) || (fx.refusal == "form" && names(strings.ToLower(text), fx.names))
}

// twinProblem holds a refuse- fixture to being a read- fixture's twin, or to
// the reason the reader's NoTwin gives why none can be.
func twinProblem(dir string, r Reader, fx fixture, all []fixture) string {
	twin, err := isTwin(dir, fx, all)
	reason, noTwin := r.NoTwin[fx.refusal]
	switch {
	case err != nil:
		return err.Error()
	case twin && noTwin:
		return fmt.Sprintf("is a read- fixture's twin, and its NoTwin reason %q says none can be", reason)
	case !twin && !noTwin:
		return fmt.Sprintf("is no read- fixture with only %q changed", fx.names)
	}
	return ""
}

// namingProblem says whether the refusal names the planted token exactly,
// or else carries a stand-in the reader keeps for that refusal alone.
func namingProblem(dir string, r Reader, fx fixture, got outcome) string {
	reason, nameless := r.Nameless[fx.refusal]
	_, noTwin := r.NoTwin[fx.refusal]
	_, hasSentinel := r.Sentinels[fx.refusal]
	named := namedBy(fx, got.text)
	if nameless {
		// A nameless reason beside a NoTwin reason is refused here, so the
		// NoTwin check below never meets a nameless reason.
		if p := namelessProblem(r, fx, got, reason, named, noTwin || hasSentinel); p != "" {
			return p
		}
	}
	switch {
	case noTwin && !hasSentinel:
		return "has no twin and no sentinel of its own case"
	case named && !noTwin:
		return ""
	}
	return standInProblem(dir, r, fx, got, nameless, noTwin)
}

// namelessProblem holds a refusal's nameless reason to the cases it may not
// stand for: a form, a refusal naming the member, one beside a sentinel or a
// NoTwin reason, one that names the token after all.
func namelessProblem(r Reader, fx fixture, got outcome, reason string, named, besideOther bool) string {
	switch {
	case fx.refusal == "form":
		return fmt.Sprintf("its nameless reason %q stands for a form, whose refusal must name it", reason)
	case namesMember(r, fx, got.text):
		return fmt.Sprintf("is refused naming %q, the format's member; drop its nameless reason", r.Member)
	case besideOther:
		return fmt.Sprintf("its nameless reason %q stands beside a sentinel or a NoTwin reason", reason)
	case named:
		return fmt.Sprintf("is refused by %q, which names %q after all; drop its nameless reason", got.text, fx.names)
	}
	return ""
}

// namesMember says whether a version or kind refusal names the format's
// member instead of the token.
func namesMember(r Reader, fx fixture, text string) bool {
	return r.Member != "" && slices.Contains([]string{"major", "version", "kind"}, fx.refusal) && names(text, r.Member)
}

// standInProblem holds a refusal that does not name its token to the
// sentinel or member that stands in for it, which garbage must not get.
func standInProblem(dir string, r Reader, fx fixture, got outcome, nameless, noTwin bool) string {
	shapes := garbage[:1]
	if noTwin {
		shapes = garbage
	}
	if sentinel, ok := r.Sentinels[fx.refusal]; ok {
		if !errors.Is(got.err, sentinel) {
			return fmt.Sprintf("is refused by %q, which neither names %q nor wraps %q", got.text, fx.names, sentinel)
		}
		return garbageProblem(dir, r, fx, shapes, func(g outcome) bool { return errors.Is(g.err, sentinel) },
			fmt.Sprintf("wraps %q, which the reader returns for garbage too", sentinel))
	}
	if namesMember(r, fx, got.text) {
		return garbageProblem(dir, r, fx, shapes, func(g outcome) bool { return names(g.text, r.Member) },
			fmt.Sprintf("is refused naming %q, which the reader names for garbage too", r.Member))
	}
	if nameless {
		return ""
	}
	return fmt.Sprintf("is refused by %q, which does not name %q", got.text, fx.names)
}

// garbageProblem reads fx with every file each garbage shape and says shared
// when a refusal gets the stand-in too.
func garbageProblem(dir string, r Reader, fx fixture, shapes []string, gets func(outcome) bool, shared string) string {
	for _, shape := range shapes {
		g, err := readStaged(r.Read, filepath.Join(dir, fx.file), shape)
		switch {
		case err != nil:
			return err.Error()
		case g.err == nil:
			return fmt.Sprintf("is read with every file %q", shape)
		case gets(g):
			return fmt.Sprintf("%s (%q)", shared, shape)
		}
	}
	return ""
}

// plantedProblem holds the token a refuse- fixture plants to its case: a
// major no read- fixture is of, a version or kind none reads.
func plantedProblem(fx fixture, all []fixture) string {
	var read []string
	for _, f := range all {
		if f.read {
			read = append(read, f.tokens...)
		}
	}
	if plantedFits(fx.refusal, fx.names, read) {
		return ""
	}
	return fmt.Sprintf("plants %q, which is no %s refusal of what the read- fixtures read", fx.names, fx.refusal)
}

func plantedFits(refusal, p string, read []string) bool {
	unread := !slices.Contains(read, p)
	switch refusal {
	case "major":
		return otherMajor(p, read)
	case "version":
		return unread && versionOfReadMajor(p, read)
	case "kind":
		return kindTokenRE.MatchString(p) && unread
	case "retired":
		return (kindTokenRE.MatchString(p) || numberRE.MatchString(p)) && unread
	}
	return wordRE.MatchString(p)
}

// otherMajor says whether p is a version of a major no read version is of.
func otherMajor(p string, read []string) bool {
	return numberRE.MatchString(p) && slices.ContainsFunc(read, numberRE.MatchString) &&
		!slices.ContainsFunc(read, func(v string) bool { return sameMajor(v, p) })
}

// versionOfReadMajor says whether p is a version of a read major, with as
// many components as a read version of it.
func versionOfReadMajor(p string, read []string) bool {
	return numberRE.MatchString(p) && slices.ContainsFunc(read, func(v string) bool {
		return sameMajor(v, p) && strings.Count(v, ".") == strings.Count(p, ".")
	})
}

// sameMajor says whether v is a number of the major p's number is of.
func sameMajor(v, p string) bool {
	m, _, _ := strings.Cut(v, ".")
	n, _, _ := strings.Cut(p, ".")
	return numberRE.MatchString(v) && m == n
}

// outcome is what a reader answered a staged fixture: its refusal, and the
// refusal's text with the staging path removed, so that no path names a
// token.
type outcome struct {
	err  error
	text string
}

// readStaged copies the fixture at src to a new directory under a neutral
// name, files 0600 and directories 0700 as the tree writes them, every file
// the garbled text if one is given, and reads it.
func readStaged(read func(string) error, src, garbled string) (out outcome, err error) {
	info, err := os.Stat(src)
	if err != nil {
		return outcome{}, err
	}
	parent, err := os.MkdirTemp("", "formatcompat-")
	if err != nil {
		return outcome{}, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(parent)) }()
	name := "fixture"
	if !info.IsDir() {
		name += filepath.Ext(src)
	}
	dst := filepath.Join(parent, name)
	if err := copyTree(src, dst, garbled); err != nil {
		return outcome{}, err
	}
	readErr := read(dst)
	if readErr == nil {
		return outcome{}, nil
	}
	text := readErr.Error()
	if resolved, rerr := filepath.EvalSymlinks(parent); rerr == nil {
		text = strings.ReplaceAll(strings.ReplaceAll(text, filepath.Join(resolved, name), ""), resolved, "")
	}
	for _, p := range []string{dst, parent, src, filepath.Dir(src)} {
		text = strings.ReplaceAll(text, p, "")
	}
	return outcome{err: readErr, text: text}, nil
}

func copyTree(src, dst, garbled string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		to := filepath.Join(dst, rel)
		switch {
		case d.IsDir():
			return os.Mkdir(to, 0o700)
		case !d.Type().IsRegular():
			return errors.New(path + " is neither a file nor a directory")
		case garbled != "":
			return os.WriteFile(to, []byte(garbled), 0o600)
		}
		b, err := os.ReadFile(path) //nolint:gosec // G304: a fixture the caller names
		if err != nil {
			return err
		}
		return os.WriteFile(to, b, 0o600)
	})
}
