package policystate_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/policystate"
)

// TestAHeldDetectorFloorKeepsOtherHoldsWaiting: while one hold has the floor,
// a second hold waits until its context ends and a raise through the second
// path is refused the same way; once the first hold raised and closed, the
// second reads the raised floor.
func TestAHeldDetectorFloorKeepsOtherHoldsWaiting(t *testing.T) {
	dir := detectorDir(t)
	h, err := policystate.HoldDetector(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if h.Floor() != detectorAt(0, "", 0) {
		t.Errorf("the held floor = %+v", h.Floor())
	}
	short := func() context.Context {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		t.Cleanup(cancel)
		return ctx
	}
	if _, err := policystate.HoldDetector(short(), dir); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a second hold while held = %v, want a wait that ends with its context", err)
	}
	if _, err := policystate.RaiseDetector(short(), dir, detectorAt(5, d5, 1)); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a raise while held = %v, want a wait that ends with its context", err)
	}
	if f, err := h.Raise(detectorAt(5, d5, 1)); err != nil || f != detectorAt(5, d5, 1) || h.Floor() != f {
		t.Fatalf("Raise = %+v, %v", f, err)
	}
	closedHold(t, h)
	again, err := policystate.HoldDetector(short(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = again.Close() }()
	if again.Floor() != detectorAt(5, d5, 1) {
		t.Errorf("the floor a later hold reads = %+v", again.Floor())
	}
}

// closedHold closes h twice, the second time doing nothing, and fails unless
// a raise through it is refused after.
func closedHold(t *testing.T, h *policystate.DetectorHold) {
	t.Helper()
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil {
		t.Errorf("a second Close = %v", err)
	}
	if _, err := h.Raise(detectorAt(5, d5, 2)); !errors.Is(err, policystate.ErrClosed) {
		t.Errorf("Raise after Close = %v, want ErrClosed", err)
	}
}

// TestAHeldDetectorFloorRaisesOnlyWhatItRead: a raise through a hold whose
// file another writer changed without the lock is refused and leaves that
// file as the writer left it; one raise past the floor is taken and a second
// at the same sequence is refused.
func TestAHeldDetectorFloorRaisesOnlyWhatItRead(t *testing.T) {
	dir := detectorDir(t)
	h, err := policystate.HoldDetector(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	file := filepath.Join(dir, "detector.floor.json")
	writeFile(t, file, detectorAt5Acme)
	if _, err := h.Raise(detectorAt(6, d6, 8)); !errors.Is(err, policystate.ErrDetectorMoved) {
		t.Errorf("a raise over a changed file = %v, want ErrDetectorMoved", err)
	}
	if got := readFile(t, file); got != detectorAt5Acme {
		t.Errorf("the refused raise wrote %q", got)
	}
	writeFile(t, file, detectorEmptyAcme)
	if _, err := h.Raise(detectorAt(5, d5, 1)); err != nil {
		t.Fatalf("the raise over the file as read: %v", err)
	}
	if _, err := h.Raise(detectorAt(6, d6, 1)); !errors.Is(err, policystate.ErrDetectorBelowFloor) {
		t.Errorf("a second raise at the sequence = %v, want ErrDetectorBelowFloor", err)
	}
	other := detectorAt(6, d6, 2)
	other.Detector = "beta"
	if _, err := h.Raise(other); !errors.Is(err, policystate.ErrDetectorScope) {
		t.Errorf("a raise of another scope = %v, want ErrDetectorScope", err)
	}
}

// TestResetDetectorSetsAnyFloorAndRecordsWhy: a reset lowers the floor,
// records the reason and the floor it replaced in the file, and returns that
// floor; a raise keeps the note; the same reset again writes nothing; another
// scope, no reason, a reason with a line break and a serial with no digest
// are refused, writing nothing.
func TestResetDetectorSetsAnyFloorAndRecordsWhy(t *testing.T) {
	dir := detectorDir(t)
	file := filepath.Join(dir, "detector.floor.json")
	if _, err := policystate.RaiseDetector(t.Context(), dir, detectorAt(5, d5, 7)); err != nil {
		t.Fatal(err)
	}
	from, err := policystate.ResetDetector(t.Context(), dir, detectorAt(2, d6, 3), "forged report")
	if err != nil || from != detectorAt(5, d5, 7) {
		t.Fatalf("ResetDetector = %+v, %v", from, err)
	}
	reset := `{"schema_version":"1.0","detector":"acme-scan","tenant":"t1","project":"A","serial":2,"digest":"` + d6 + `","sequence":3,` +
		`"reset_reason":"forged report","reset_from":{"serial":5,"digest":"` + d5 + `","sequence":7}}` + "\n"
	if got := readFile(t, file); got != reset {
		t.Errorf("the reset file = %q, want %q", got, reset)
	}
	if again, err := policystate.ResetDetector(t.Context(), dir, detectorAt(2, d6, 3), "forged report"); err != nil || again != detectorAt(5, d5, 7) {
		t.Errorf("the same reset again = %+v, %v; want the floor the first replaced", again, err)
	}
	if _, err := policystate.RaiseDetector(t.Context(), dir, detectorAt(2, d6, 4)); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, file); !strings.Contains(got, `"sequence":4,"reset_reason":"forged report","reset_from":{"serial":5,`) {
		t.Errorf("a raise after the reset left %q", got)
	}
	refusedResets(t, dir)
}

// refusedResets fails unless each reset below is refused as named and
// leaves the floor file in dir as it was.
func refusedResets(t *testing.T, dir string) {
	t.Helper()
	file := filepath.Join(dir, "detector.floor.json")
	before := readFile(t, file)
	other := detectorAt(1, d5, 1)
	other.Project = "B"
	for name, c := range map[string]struct {
		to     policystate.DetectorFloor
		reason string
		want   error
	}{
		"another scope":     {other, "why", policystate.ErrDetectorScope},
		"no reason":         {detectorAt(1, d5, 1), "", policystate.ErrReason},
		"a line break":      {detectorAt(1, d5, 1), "one\ntwo", policystate.ErrReason},
		"a serial, no hash": {detectorAt(1, "", 1), "why", policystate.ErrDetectorInvalid},
	} {
		if _, err := policystate.ResetDetector(t.Context(), dir, c.to, c.reason); !errors.Is(err, c.want) {
			t.Errorf("%s: ResetDetector = %v, want %v", name, err, c.want)
		}
		if got := readFile(t, file); got != before {
			t.Errorf("%s: the refused reset wrote %q", name, got)
		}
	}
}

// TestResetDetectorWritesAMissingFloorAgain: a reset of a floor whose file
// is gone writes it, its note saying the reset found no file.
func TestResetDetectorWritesAMissingFloorAgain(t *testing.T) {
	dir := detectorDir(t)
	file := filepath.Join(dir, "detector.floor.json")
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	from, err := policystate.ResetDetector(t.Context(), dir, detectorAt(0, "", 0), "floor file lost")
	if err != nil || from != detectorAt(0, "", 0) {
		t.Fatalf("ResetDetector of a missing file = %+v, %v", from, err)
	}
	missing := `{"schema_version":"1.0","detector":"acme-scan","tenant":"t1","project":"A","serial":null,"digest":null,"sequence":0,` +
		`"reset_reason":"floor file lost","reset_from":null}` + "\n"
	if got := readFile(t, file); got != missing {
		t.Errorf("the file written again = %q, want %q", got, missing)
	}
}

// TestADetectorFloorFileWithABrokenNoteIsRefused: a reset_from with no
// reason, a reason with no valid floor and a reset_from that is no object
// each make the file one no read takes.
func TestADetectorFloorFileWithABrokenNoteIsRefused(t *testing.T) {
	dir := detectorDir(t)
	file := filepath.Join(dir, "detector.floor.json")
	head := `{"schema_version":"1.0","detector":"acme-scan","tenant":"t1","project":"A","serial":null,"digest":null,"sequence":0,`
	for name, tail := range map[string]string{
		"a reset_from with no reason": `"reset_reason":null,"reset_from":{"serial":null,"digest":null,"sequence":0}}`,
		"a prior serial, no digest":   `"reset_reason":"why","reset_from":{"serial":5,"digest":null,"sequence":0}}`,
		"a reset_from of a string":    `"reset_reason":"why","reset_from":"none"}`,
		"a member too many":           `"reset_reason":"why","reset_from":{"serial":null,"digest":null,"sequence":0,"x":1}}`,
	} {
		writeFile(t, file, head+tail+"\n")
		if _, err := policystate.ReadDetector(t.Context(), dir, scopeAcme); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	writeFile(t, file, head+`"reset_reason":"why","reset_from":{"serial":null,"digest":null,"sequence":0}}`+"\n")
	if _, err := policystate.ReadDetector(t.Context(), dir, scopeAcme); err != nil {
		t.Errorf("the note well formed, the control: %v", err)
	}
}
