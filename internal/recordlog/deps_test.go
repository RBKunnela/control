package recordlog

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// refusedImports are the packages that would hand a consumer files: the port
// names no file-system type. The kind imports this package, so an import of
// the kind here is a cycle the compiler refuses already.
var refusedImports = []string{"os", "io/fs", "io/ioutil", "path/filepath", "syscall", "golang.org/x/sys/unix"}

// TestThePortImportsNoFileSystemTypes: no Go file of the package, whatever
// its build constraints, imports a package of file-system types.
func TestThePortImportsNoFileSystemTypes(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		read++
		for _, spec := range f.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(refusedImports, path) {
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
	// A glob that found only tests examined nothing, and would pass.
	if read < 3 {
		t.Fatalf("read the imports of %d production file(s); the package has more", read)
	}
}
