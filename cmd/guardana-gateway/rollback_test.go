package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/guardana/control/internal/holdjournal"
)

// TestAnOlderJournalAndLedgerPutBackRunNothingAgain: a plane process over
// the file provider holds a material call, an approver in this process
// approves it, and the retry runs at the upstream once. The hold journal,
// its ledger inside it, is then put back as a copy taken earlier: with the
// entry held, before the answer and the spend; mid-resume, from inside the
// upstream's run, the spend marked and the action started; and mid-close, a
// plane closing the held trail before the answer. A new plane over each is
// sent the identical call within the approval's lifetime, and the upstream
// still counts one run: mid-resume the ledger kept the spend and the call is
// refused as already used; otherwise the call is held anew.
func TestAnOlderJournalAndLedgerPutBackRunNothingAgain(t *testing.T) {
	for _, at := range []string{"held", "mid-resume", "mid-close"} {
		t.Run(at, func(t *testing.T) {
			tr := newTree(t)
			records, holds := tr.fileProvider(t)
			up := tr.approveConfiguration(t, newAcceptingCollector(t).url)
			older := filepath.Join(t.TempDir(), "holds")
			heldApproval := runOnceCopyingTheJournal(t, tr, up, records, holds, older, at)
			if err := os.RemoveAll(holds); err != nil {
				t.Fatal(err)
			}
			copyTree(t, older, holds)

			again := tr.startPlane(t)
			replay := callTransfer(t, connectAgent(t, again.address(t)), "a")
			again.stop(t)
			if ran := up.count(); ran != 1 {
				t.Errorf("the upstream ran %d times; the identical call over the older journal ran again: %+v", ran, replay.StructuredContent)
			}
			expectNothingRunAgain(t, at, replay, heldApproval)
		})
	}
}

// runOnceCopyingTheJournal holds a call on a plane process, answers it and
// runs the approved retry, copying the hold journal in holds into older at
// the point at names, then stops the plane. It returns the approval the call
// was held under.
func runOnceCopyingTheJournal(t *testing.T, tr tree, up *counted, records, holds, older, at string) string {
	t.Helper()
	first := tr.startPlane(t)
	agent := connectAgent(t, first.address(t))
	held := pendingApproval(t, callTransfer(t, agent, "a"))
	if at != "mid-resume" {
		copyTree(t, holds, older)
	}
	if at == "mid-close" {
		markClosing(t, older)
	}
	copiedInRun := make(chan error, 1)
	if at == "mid-resume" {
		up.mu.Lock()
		up.ranHook = func() { copiedInRun <- copyTreeOf(holds, older) }
		up.mu.Unlock()
	}
	answerFrom(t, records, held, true)
	if granted := callTransfer(t, agent, "a"); granted.IsError {
		t.Fatalf("the approved retry was refused: %+v", granted.StructuredContent)
	}
	first.stop(t)
	if at == "mid-resume" {
		select {
		case err := <-copiedInRun:
			if err != nil {
				t.Fatalf("copying the journal inside the run: %v", err)
			}
		default:
			t.Fatal("the run never reached the upstream, so no journal was copied inside it")
		}
	}
	if ran := up.count(); ran != 1 {
		t.Fatalf("the upstream ran %d times before the journal was put back, want 1", ran)
	}
	return held
}

// expectNothingRunAgain fails the test unless the identical call replayed
// over a journal copied at at was not run: mid-resume it is refused as an
// approval already used, otherwise held anew under an approval other than
// heldApproval.
func expectNothingRunAgain(t *testing.T, at string, replay *sdk.CallToolResult, heldApproval string) {
	t.Helper()
	body := planeFields(replay.Meta)
	if at == "mid-resume" {
		codes, _ := body["reason_codes"].([]any)
		if !replay.IsError || body["answer"] != "blocked" || !slices.Contains(codes, any("APPROVAL_ALREADY_USED")) {
			t.Errorf("the identical call over a journal mid-resume answered %v; want APPROVAL_ALREADY_USED from the spend the ledger kept", body)
		}
		return
	}
	if id := pendingApproval(t, replay); id == heldApproval {
		t.Errorf("the identical call over the older journal is held under the approval already spent, %s", id)
	}
}

// markClosing moves every held entry of the journal in dir to closing, as a
// plane does before it writes a held trail's closing records.
func markClosing(t *testing.T, dir string) {
	t.Helper()
	j, err := holdjournal.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	listing, err := j.List(context.Background(), 100)
	if err == nil && len(listing.Held) == 0 {
		err = errors.New("the journal holds no held entry")
	}
	for _, e := range listing.Held {
		if err == nil {
			err = j.Mark(context.Background(), e.IDs.RequestID, holdjournal.StateClosing)
		}
	}
	if err = errors.Join(err, j.Close()); err != nil {
		t.Fatalf("marking the held entries closing: %v", err)
	}
}

// copyTree copies the directory from to the new directory to, every
// directory and file with its permission bits.
func copyTree(t *testing.T, from, to string) {
	t.Helper()
	if err := copyTreeOf(from, to); err != nil {
		t.Fatalf("copying %s: %v", from, err)
	}
}

func copyTreeOf(from, to string) error {
	return filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		target := filepath.Join(to, rel)
		if d.IsDir() {
			if err := os.Mkdir(target, info.Mode().Perm()); err != nil {
				return err
			}
			return os.Chmod(target, info.Mode().Perm())
		}
		raw, err := os.ReadFile(path) //nolint:gosec // G304: a file under the test's temp dir
		if err != nil {
			return err
		}
		if err := os.WriteFile(target, raw, info.Mode().Perm()); err != nil {
			return err
		}
		return os.Chmod(target, info.Mode().Perm())
	})
}
