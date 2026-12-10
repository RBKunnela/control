package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	"github.com/guardana/control/internal/operators"
	"github.com/guardana/control/internal/reviewlog"
	"github.com/guardana/control/internal/reviewlog/review"
	"github.com/guardana/control/internal/trust"
)

const (
	findingsHistoryName = "findings history"
	findingsHistoryForm = "--reviews <dir> --findings <dir>\n" +
		"      [--roster <f> --root-key <f> --roster-floor <dir>]"
)

type findingsHistoryArgs struct {
	reviews                string
	findings               valueList
	roster, rootKey, floor string
}

func findingsHistoryFlags(command string, out io.Writer) (*flag.FlagSet, *findingsHistoryArgs) {
	flags := commandFlags(command, out)
	a := &findingsHistoryArgs{}
	flags.StringVar(&a.reviews, "reviews", "", "the reviews log `dir` to read, as it is now; nothing is written")
	flags.Var(&a.findings, "findings", "a findings log `dir` of the log's tenant and project, supervise's or a detector's, "+
		"each review judged against the findings it holds now; given once or twice")
	flags.StringVar(&a.roster, "roster", "", "the plane's trust.roster `f`, which every signed review's signature and its operator's grant "+
		"are judged against now; a review written under a later serial is not verifiable against it, and without it a signature is shown "+
		"signed and not verified")
	flags.StringVar(&a.rootKey, "root-key", "", "the plane's trust.root_public_key `f`, which the roster has to verify under")
	flags.StringVar(&a.floor, "roster-floor", "", "the authority floor `dir` the reviews are signed under, operators floor init made "+
		"for the roster's id, read and never raised; a roster below it or forked from it is refused, and so is a floor at no serial")
	return flags, a
}

func findingsHistoryFlagSet(command string, out io.Writer) *flag.FlagSet {
	flags, _ := findingsHistoryFlags(command, out)
	return flags
}

// findingsHistoryCommand prints every review the reviews log holds, in log
// order, each against the findings as they are now: a verdict changed since
// the review, a group whose members changed, and a target the findings logs
// no longer hold; with a roster, each signed review's signature, bound to its
// place in the log, and its operator's grant are judged against it. It exits
// 0 when every review was judged, 1 when one could not be or its signature
// or grant was not upheld, and 2 when the logs, the roster or its floor were
// refused or nothing was printed.
func findingsHistoryCommand(args []string, stdout, stderr io.Writer) int {
	flags, a := findingsHistoryFlags(findingsHistoryName, io.Discard)
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !a.usable() {
		return usageError(stderr, findingsHistoryName, "takes --reviews and --findings once or twice, "+
			"--roster, --root-key and --roster-floor all three or none, and no argument")
	}
	ctx, cancel := context.WithTimeout(context.Background(), reviewWait)
	defer cancel()
	check, err := a.signatureCheck(ctx, stderr)
	if err != nil {
		return usageError(stderr, findingsHistoryName, err.Error())
	}
	c, err := reviewlog.Read(a.reviews)
	if err != nil {
		return usageError(stderr, findingsHistoryName, fmt.Sprintf("--reviews %s: %v", logName(a.reviews), err))
	}
	findings, err := readReviewFindings(a.findings)
	if err != nil {
		return usageError(stderr, findingsHistoryName, err.Error())
	}
	if err := ofProject(findings, c.Tenant, c.Project); err != nil {
		return usageError(stderr, findingsHistoryName, err.Error())
	}
	lines, unjudged, unverified := historyText(ctx, a.reviews, c, findings, check)
	if _, err := io.WriteString(stdout, lines); err != nil {
		return usageError(stderr, findingsHistoryName, fmt.Sprintf("writing to standard output: %v", err))
	}
	if err := historyProblems(unjudged, unverified); err != nil {
		return fail(stderr, findingsHistoryName, err)
	}
	return exitOK
}

// usable reports whether the flags name the logs to read, and the roster,
// its root key and its floor, or none of them.
func (a findingsHistoryArgs) usable() bool {
	trusted := a.roster != "" || a.rootKey != "" || a.floor != ""
	return a.reviews != "" && len(a.findings) >= 1 && len(a.findings) <= 2 && (!trusted || a.roster != "" && a.rootKey != "" && a.floor != "")
}

// signatureCheck is the roster the flags name, verified under the root key
// and usable now, with a roster port over its file under the floor the flags
// name, which it reads and never raises, or none when they name none. A
// roster the port does not take under that floor, or a floor it cannot use,
// is refused.
func (a findingsHistoryArgs) signatureCheck(ctx context.Context, stderr io.Writer) (signatureCheck, error) {
	if a.roster == "" {
		return signatureCheck{}, nil
	}
	doc, err := readRoster(a.roster, a.rootKey, &rosterNote{w: stderr, command: findingsHistoryName})
	if err != nil {
		return signatureCheck{}, err
	}
	root, err := readPublicKey("--root-key", a.rootKey)
	if err != nil {
		return signatureCheck{}, err
	}
	roster, err := openRoster(ctx, trust.Config{Kind: trust.KindFile, Root: root, RosterID: doc.ID(), Path: a.roster, FloorDir: a.floor,
		FloorReadOnly: true, Clock: time.Now})
	if err != nil {
		return signatureCheck{}, fmt.Errorf("--roster %s: %w", a.roster, err)
	}
	if s := roster.Status(ctx); s.Health != trust.HealthUsable || s.Serial != doc.Serial() || s.Digest != doc.Digest() {
		return signatureCheck{}, fmt.Errorf("--roster %s: the roster port refused it under --roster-floor %s: %s", a.roster, a.floor, heldCause(s, doc.ID()))
	}
	authn, err := operators.NewAuthenticator("", roster, operators.Bounds{})
	if err != nil {
		return signatureCheck{}, err
	}
	authz, err := operators.NewAuthorizer("", roster, operators.Bounds{})
	if err != nil {
		return signatureCheck{}, err
	}
	return signatureCheck{roster: &doc, authn: authn, authz: authz}, nil
}

// heldCause is why the roster port holds another roster of id than the one
// read, or none.
func heldCause(s trust.Status, id string) string {
	switch s.Last {
	case trust.CauseNone:
		return "the roster file changed while it was read"
	case trust.CauseFloorNoSerial:
		return string(s.Last) + ": the floor holds no serial of roster " + oneLine(id) + ", so it refuses no older roster"
	}
	return string(s.Last)
}

// historyProblems is the failure of a history that printed unjudged reviews
// it could not judge and unverified signatures it did not verify, and nil
// when there are none.
func historyProblems(unjudged, unverified int) error {
	var problems []error
	if unjudged > 0 {
		problems = append(problems, fmt.Errorf("%d review(s) name a target the findings logs given do not hold", unjudged))
	}
	if unverified > 0 {
		problems = append(problems, fmt.Errorf("%d review(s) whose signature was not verified against the roster given", unverified))
	}
	return errors.Join(problems...)
}

// ofProject refuses findings holding one of another tenant or project.
func ofProject(findings []*findingv1alpha1.FindingRecord, tenant, project string) error {
	for _, f := range findings {
		if f.GetTenantId() != tenant || f.GetProjectId() != project {
			return fmt.Errorf("the findings logs given hold a finding of another tenant or project than the reviews log's, "+
				"tenant %s project %s", tenant, project)
		}
	}
	return nil
}

// historyText is the reviews of c as findings judge them now and check
// verifies their authors, how many name a target findings do not hold, and
// how many signatures check did not verify.
func historyText(ctx context.Context, dir string, c reviewlog.Committed, findings []*findingv1alpha1.FindingRecord, check signatureCheck) (string, int, int) {
	var b strings.Builder
	b.WriteString("reviews log " + oneLine(logName(dir)) + ", log " + oneLine(c.LogID) + ": tenant " + oneLine(c.Tenant) + " project " +
		oneLine(c.Project) + ", " + strconv.Itoa(len(c.Lines)) + " review(s), each revision counted within this log")
	if c.Tail > 0 {
		b.WriteString(", " + strconv.FormatInt(c.Tail, 10) + " byte(s) after the last whole line not read")
	}
	b.WriteString("\n")
	heads := map[string]int64{}
	for _, l := range c.Lines {
		heads[l.Review.Target.ID()] = l.Review.Revision
	}
	bases := map[string]string{}
	j := judge{findings: findings, groups: map[review.By]map[string]review.Group{}}
	unjudged, unverified := 0, 0
	for _, l := range c.Lines {
		r := l.Review
		latest := ""
		if heads[r.Target.ID()] == r.Revision {
			latest = " (latest)"
		}
		b.WriteString("review of " + targetText(r.Target) + " revision " + strconv.FormatInt(r.Revision, 10) + latest + ": " + stateText(r) + "\n")
		author, verified := check.verdict(ctx, l, review.Binding{LogID: c.LogID, Base: bases[r.Target.ID()]})
		bases[r.Target.ID()] = l.Digest
		if !verified {
			unverified++
		}
		b.WriteString("  author   " + author + "\n")
		b.WriteString("  at       " + r.ReviewedAt.UTC().Format("2006-01-02T15:04:05Z") + "\n")
		if r.Note != "" {
			b.WriteString("  note     " + strconv.Quote(r.Note) + "\n")
		}
		now, ok := j.now(r)
		if !ok {
			unjudged++
		}
		b.WriteString("  " + now + "\n")
	}
	return b.String(), unjudged, unverified
}

// judge holds the findings reviews are judged against, and their groups
// under each key once formed.
type judge struct {
	findings []*findingv1alpha1.FindingRecord
	groups   map[review.By]map[string]review.Group
}

// now says how r's target stands now, and false when the findings hold no
// such target.
func (j judge) now(r review.Review) (string, bool) {
	t := r.Target
	if t.Group.ID == "" {
		var last *findingv1alpha1.FindingRecord
		for _, f := range j.findings {
			if f.GetFinding().GetFindingId() == t.FindingID {
				last = f
			}
		}
		if last == nil {
			return "verdict  " + t.Verdict + " seen; the finding is not in the findings logs given, so its verdict now is unknown", false
		}
		v, ok := review.VerdictName(last.GetFinding().GetVerdict())
		switch {
		case !ok:
			return "verdict  " + t.Verdict + " seen; the finding's verdict now is none a review records", false
		case v != t.Verdict:
			return "verdict  " + t.Verdict + " seen, " + v + " now: verdict changed since review", true
		}
		return "verdict  " + t.Verdict + " seen, unchanged", true
	}
	g, ok, err := j.group(t.Group.By, r)
	switch {
	case err != nil:
		return "members  " + strconv.Itoa(len(t.Group.Members)) + " bound; the group now is unknown: " + oneLine(err.Error()), false
	case !ok:
		return "members  " + strconv.Itoa(len(t.Group.Members)) + " bound; the findings logs given hold none of the group now", false
	case g.Digest != t.Group.Digest:
		return "members  " + strconv.Itoa(len(t.Group.Members)) + " bound, " + strconv.Itoa(len(g.Members)) +
			" now: members changed since review, and the review covers only those it bound", true
	}
	if changed := verdictsChanged(t.Group.Members, g.Members); changed > 0 {
		return "members  " + strconv.Itoa(len(t.Group.Members)) + " bound, unchanged; " + strconv.Itoa(changed) + " verdict(s) changed since review", true
	}
	return "members  " + strconv.Itoa(len(t.Group.Members)) + " bound, unchanged", true
}

// group is the group r names as the findings form it now under by.
func (j judge) group(by review.By, r review.Review) (review.Group, bool, error) {
	if _, formed := j.groups[by]; !formed {
		g, err := review.GroupFindings(by, r.Tenant, r.Project, j.findings)
		if err != nil {
			return review.Group{}, false, err
		}
		j.groups[by] = map[string]review.Group{}
		for _, grp := range g.Groups {
			j.groups[by][grp.ID] = grp
		}
	}
	g, ok := j.groups[by][r.Target.Group.ID]
	return g, ok, nil
}

// verdictsChanged counts the members of then whose verdict is another in
// now; both hold the same findings in order.
func verdictsChanged(then, now []review.Member) int {
	n := 0
	for i := range then {
		if i < len(now) && then[i].Verdict != now[i].Verdict {
			n++
		}
	}
	return n
}
