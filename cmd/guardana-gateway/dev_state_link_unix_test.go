//go:build unix

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// linkedWorkingDir makes base/a/x, base/b and base/b/link -> ../a/x, and
// moves into base/b/link the way a shell does, PWD naming the link: "../st"
// then names base/b/st by its text and base/a/st by the kernel's path.
func linkedWorkingDir(t *testing.T) string {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"a/x", "b"} {
		if err := os.MkdirAll(filepath.Join(base, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(base, "b", "link")
	if err := os.Symlink("../a/x", link); err != nil {
		t.Fatal(err)
	}
	t.Chdir(link)
	t.Setenv("PWD", link)
	return base
}

// TestAStatePastALinkIsRefusedWhereItsTextNamesADirectory: a relative
// --state after a cd into a link is refused when the directory its text
// names exists, and that directory is left untouched.
func TestAStatePastALinkIsRefusedWhereItsTextNamesADirectory(t *testing.T) {
	base := linkedWorkingDir(t)
	named := filepath.Join(base, "b", "st")
	if err := os.Mkdir(named, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := refuseState("../st"); err == nil {
		t.Errorf("refuseState(../st) with %s present = nil, want it refused as existing", named)
	}
	if _, err := makeState("../st"); err == nil {
		t.Errorf("makeState(../st) with %s present = nil, want it refused as existing", named)
	}
	if entries, err := os.ReadDir(named); err != nil || len(entries) != 0 {
		t.Errorf("%s after the refusals holds %v (%v), want it untouched", named, entries, err)
	}
}

// TestAStatePastALinkIsLaidOutWhereItsTextNames: a relative --state after a
// cd into a link is laid out where its text names, never where the kernel's
// path reaches.
func TestAStatePastALinkIsLaidOutWhereItsTextNames(t *testing.T) {
	base := linkedWorkingDir(t)
	named, reached := filepath.Join(base, "b", "st"), filepath.Join(base, "a", "st")
	st, err := makeState("../st")
	if err != nil {
		t.Fatalf("makeState(../st) with neither directory present: %v", err)
	}
	if st.dir != named {
		t.Errorf("the state is %s, want %s", st.dir, named)
	}
	if _, err := os.Stat(filepath.Join(named, stateSpool)); err != nil {
		t.Errorf("the spool is not under %s: %v", named, err)
	}
	if _, err := os.Lstat(reached); err == nil {
		t.Errorf("%s was made too, want only %s", reached, named)
	}
}

// TestAnAttemptsStatePastALinkIsTheDirectoryItsTextNames: attempts lays its
// relative --state out where its text names, after a cd into a link, and
// refuses it there when it exists.
func TestAnAttemptsStatePastALinkIsTheDirectoryItsTextNames(t *testing.T) {
	base := linkedWorkingDir(t)
	named, reached := filepath.Join(base, "b", "st"), filepath.Join(base, "a", "st")
	if err := os.Mkdir(named, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := makeAttemptState("../st"); err == nil {
		t.Errorf("makeAttemptState(../st) with %s present = nil, want it refused as existing", named)
	}
	if err := os.Remove(named); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(reached); err == nil {
		if err := os.Remove(reached); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := makeAttemptState("../st")
	if err != nil {
		t.Fatalf("makeAttemptState(../st) with neither directory present: %v", err)
	}
	if dir != named {
		t.Errorf("the state is %s, want %s", dir, named)
	}
	if _, err := os.Lstat(reached); err == nil {
		t.Errorf("%s was made too, want only %s", reached, named)
	}
}

// TestAScenarioStatePastALinkIsTheDirectoryItsTextNames: the --state of dev
// scenarios is made where its text names, after a cd into a link, and
// refused there when it exists.
func TestAScenarioStatePastALinkIsTheDirectoryItsTextNames(t *testing.T) {
	base := linkedWorkingDir(t)
	named, reached := filepath.Join(base, "b", "st"), filepath.Join(base, "a", "st")
	if err := os.Mkdir(named, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := makeScenarioState("../st"); err == nil {
		t.Errorf("makeScenarioState(../st) with %s present = nil, want it refused as existing", named)
	}
	if err := os.Remove(named); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(reached); err == nil {
		if err := os.Remove(reached); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := makeScenarioState("../st")
	if err != nil {
		t.Fatalf("makeScenarioState(../st) with neither directory present: %v", err)
	}
	if dir != named {
		t.Errorf("the state is %s, want %s", dir, named)
	}
	if _, err := os.Lstat(reached); err == nil {
		t.Errorf("%s was made too, want only %s", reached, named)
	}
	if dir, err := makeScenarioState(""); dir != "" || err != nil {
		t.Errorf("makeScenarioState(\"\") = %q, %v; want nothing made", dir, err)
	}
}
