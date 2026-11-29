package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/internal/approvals/inbox"
)

// filledTo fills dir with names no answer takes until it holds n.
func filledTo(t *testing.T, dir string, n int) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	failOn(t, err)
	for i := len(entries); i < n; i++ {
		failOn(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("pad-%05d", i)), nil, 0o600))
	}
}

// TestAnAnswerFiledEarlierPastTheListingBoundIsPassedOver: this key's own
// rejection under its exact name is the answer filed earlier while the inbox
// holds 4096 names. With one more the plane's listing is truncated, so the
// command passes it over, says so, and files under the next label.
func TestAnAnswerFiledEarlierPastTheListingBoundIsPassedOver(t *testing.T) {
	for _, entries := range []int{4096, 4097} {
		t.Run(strconv.Itoa(entries), func(t *testing.T) {
			s := newSquatSetup(t)
			if code, _, stderr := invoke(t, "approvals", "reject", "--key", s.keyFile, "--inbox", s.box, s.dir, waitingID); code != exitOK {
				t.Fatalf("first reject: exit %d, %q", code, stderr)
			}
			filledTo(t, s.box, entries)
			code, stdout, stderr := invoke(t, "approvals", "reject", "--key", s.keyFile, "--inbox", s.box, s.dir, waitingID)
			if entries == 4096 {
				if code != exitFail || stdout != "" || !strings.Contains(stderr, "this account's own") {
					t.Errorf("exit %d, stdout %q, stderr %q; want refused as this account's own answer", code, stdout, stderr)
				}
				return
			}
			fresh := waitingID + "." + keyLabel(s.pub) + "-reject-2.answer"
			if code != exitOK || !strings.Contains(stdout, fresh) || !strings.Contains(stderr, s.first+thisAnswerText) {
				t.Errorf("exit %d, stdout %q, stderr %q; want filed as %s, the taken name said to hold this answer", code, stdout, stderr, fresh)
			}
		})
	}
}

// swapCase is an inbox the command opens, and what a writer of its parent
// puts at its path once it is open.
type swapCase struct {
	// plant fills the inbox; own is this key's rejection, filed elsewhere.
	plant func(t *testing.T, s squatSetup, own string)
	// decoy is the name own is linked under in the directory put at the path.
	decoy string
	// fresh is the label the rejection must be filed under.
	fresh string
}

func swapCases(s squatSetup) map[string]swapCase {
	label := waitingID + "." + keyLabel(s.pub)
	return map[string]swapCase{
		"the listing": {
			plant: func(t *testing.T, s squatSetup, own string) {
				link(t, own, filepath.Join(s.box, s.first))
				filledTo(t, s.box, inbox.MaxInboxEntries+1)
			},
			decoy: s.first, fresh: label + "-reject-2.answer",
		},
		"the owner": {
			plant: func(t *testing.T, s squatSetup, _ string) {
				failOn(t, os.WriteFile(filepath.Join(s.box, s.first), []byte("junk"), 0o600))
				_, env := rejectedElsewhere(t, s.dir, s.keyFile, waitingID)
				writeEnvelope(t, filepath.Join(s.box, label+"-reject-2.answer"), env)
			},
			decoy: label + "-reject-2.answer", fresh: label + "-reject-3.answer",
		},
	}
}

// TestTheInboxIsJudgedThroughTheDirectoryOpened: once the command has opened
// the inbox, a writer of its parent can move it and put a directory of its
// own at the path, holding this key's rejection under a taken name. Only the
// file at own's inode counts as this account's. Who owns a taken name and
// whether the inbox lists it are read through the directory opened, so the
// rejection is filed there under a fresh label.
func TestTheInboxIsJudgedThroughTheDirectoryOpened(t *testing.T) {
	for name := range swapCases(squatSetup{}) {
		t.Run(name, func(t *testing.T) {
			s := newSquatSetup(t)
			c := swapCases(s)[name]
			own, _ := rejectedElsewhere(t, s.dir, s.keyFile, waitingID)
			ownInfo, err := os.Lstat(own)
			failOn(t, err)
			c.plant(t, s, own)
			opened := s.box + ".opened"
			swapped := false
			prev := ownedHere
			t.Cleanup(func() { ownedHere = prev })
			ownedHere = func(info fs.FileInfo) bool {
				if !swapped {
					swapped = true
					failOn(t, os.Rename(s.box, opened))
					failOn(t, os.Mkdir(s.box, 0o700))
					link(t, own, filepath.Join(s.box, c.decoy))
				}
				return os.SameFile(info, ownInfo)
			}
			code, _, stderr := invoke(t, "approvals", "reject", "--key", s.keyFile, "--inbox", s.box, s.dir, waitingID)
			if code != exitOK || !swapped {
				t.Fatalf("exit %d, swapped %v, stderr %q; want the rejection filed in the directory opened", code, swapped, stderr)
			}
			if body := signedBody(t, filepath.Join(opened, c.fresh), s.pub); body["decision"] != "reject" || body["approvalId"] != waitingID {
				t.Errorf("%s holds %v", c.fresh, body)
			}
		})
	}
}
