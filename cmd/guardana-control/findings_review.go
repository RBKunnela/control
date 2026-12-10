package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/reviewlog"
	"github.com/guardana/control/internal/reviewlog/review"
)

const (
	findingsReviewName = "findings review"
	findingsReviewForm = "--reviews <dir> --findings <dir> --finding <id>\n" +
		"      [--group-by <key>] --state <state> [--disposition <d>] [--note <text>] --base <n>\n" +
		"      (--author <name> | --key <f> --roster <f> --root-key <f> --roster-floor <dir>)"
)

// reviewWait bounds a review's wait on the roster.
var reviewWait = 30 * time.Second

type findingsReviewArgs struct {
	reviews                   string
	findings                  valueList
	finding, groupBy          string
	state, disposition, note  string
	base                      int64
	author                    string
	key, roster, rootKey, flr string
}

func findingsReviewFlags(command string, out io.Writer) (*flag.FlagSet, *findingsReviewArgs) {
	flags := commandFlags(command, out)
	a := &findingsReviewArgs{base: -1}
	flags.StringVar(&a.reviews, "reviews", "", "the reviews log `dir` of the finding's tenant and project, made on the first review")
	flags.Var(&a.findings, "findings", "a findings log `dir` the finding is in: supervise's log or a detector findings log; "+
		"given once or twice, every finding in them of the finding's tenant and project")
	flags.StringVar(&a.finding, "finding", "", "the `id` of the finding reviewed, or of one member of the group reviewed")
	flags.StringVar(&a.groupBy, "group-by", "", "review the finding's group under this `key` instead: procedure, rule, detector, run or resource; "+
		fmt.Sprintf("the review binds the group's members now, at most %d, and covers no finding that joins it later", review.MaxGroupMembers))
	flags.StringVar(&a.state, "state", "", "the review `state`: open, in_review or closed")
	flags.StringVar(&a.disposition, "disposition", "", "what a closed review found, `d`: confirmed_issue, false_positive or accepted_risk")
	flags.StringVar(&a.note, "note", "", fmt.Sprintf("the reviewer's own words, at most %d bytes on one line; nothing fills it from a finding", review.MaxNoteBytes))
	flags.Int64Var(&a.base, "base", -1, "the revision of the target the review is written over, 0 for its first; "+
		"a revision the log moved past or does not hold is refused")
	flags.StringVar(&a.author, "author", "", "the reviewer's `name` outside a signed layout: an unauthenticated claim, labelled so wherever it is shown")
	flags.StringVar(&a.key, "key", "", "the operator's private key `f` on a signed layout, which signs the review under the review act")
	flags.StringVar(&a.roster, "roster", "", "the plane's trust.roster, naming the operator who signs")
	flags.StringVar(&a.rootKey, "root-key", "", "the plane's trust.root_public_key, which the roster has to verify under")
	flags.StringVar(&a.flr, "roster-floor", "", "an authority floor `dir` of the review's own, operators floor init made for the roster's id")
	return flags, a
}

func findingsReviewFlagSet(command string, out io.Writer) *flag.FlagSet {
	flags, _ := findingsReviewFlags(command, out)
	return flags
}

// usable reports whether the flags name every input and exactly one author:
// a claim, or an operator key with the trust to judge it.
func (a findingsReviewArgs) usable() bool {
	inputs := a.reviews != "" && len(a.findings) >= 1 && len(a.findings) <= 2 && a.finding != "" && a.state != ""
	return inputs && a.base >= 0 && a.base < policy.MaxSerial && a.oneAuthor()
}

// oneAuthor reports whether the flags name a claimed author or every input
// of an operator's signature, and not both.
func (a findingsReviewArgs) oneAuthor() bool {
	signed := a.key != "" || a.roster != "" || a.rootKey != "" || a.flr != ""
	if !signed {
		return a.author != ""
	}
	return a.author == "" && a.key != "" && a.roster != "" && a.rootKey != "" && a.flr != ""
}

// findingsReviewCommand appends one review: it exits 0 when it was written,
// 1 when it was refused or failed, which writes nothing, and 2 on a usage
// error.
func findingsReviewCommand(args []string, stdout, stderr io.Writer) int {
	flags, a := findingsReviewFlags(findingsReviewName, io.Discard)
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !a.usable() {
		return usageError(stderr, findingsReviewName, "takes --reviews, --findings once or twice, --finding, --state and --base, "+
			"with --author, or with --key, --roster, --root-key and --roster-floor, and no argument")
	}
	r, err := a.review(time.Now())
	if err != nil {
		return usageError(stderr, findingsReviewName, err.Error())
	}
	findings, err := readReviewFindings(a.findings)
	if err != nil {
		return fail(stderr, findingsReviewName, err)
	}
	if err := targetOf(&r, *a, findings); err != nil {
		return fail(stderr, findingsReviewName, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), reviewWait)
	defer cancel()
	written, err := appendReview(a.reviews, r, func(place review.Binding) ([]byte, error) { return a.sign(ctx, r, place, stderr) })
	if err != nil {
		return fail(stderr, findingsReviewName, err)
	}
	if _, err := io.WriteString(stdout, reviewWritten(a.reviews, written)); err != nil {
		return fail(stderr, findingsReviewName, fmt.Errorf("writing to standard output: %w; the review was written", err))
	}
	return exitOK
}

// review is the review the flags state at now, its target and tenant not
// found yet.
func (a findingsReviewArgs) review(now time.Time) (review.Review, error) {
	state, ok := review.ParseState(a.state)
	if !ok {
		return review.Review{}, fmt.Errorf("--state %s: not open, in_review or closed", strconv.Quote(a.state))
	}
	var disposition review.Disposition
	switch {
	case state == review.StateClosed:
		if disposition, ok = review.ParseDisposition(a.disposition); !ok {
			return review.Review{}, errors.New("--state closed takes --disposition confirmed_issue, false_positive or accepted_risk")
		}
	case a.disposition != "":
		return review.Review{}, errors.New("--disposition is what a closed review found; --state is not closed")
	}
	if a.groupBy != "" {
		if _, ok := review.ParseBy(a.groupBy); !ok {
			return review.Review{}, fmt.Errorf("--group-by %s: not procedure, rule, detector, run or resource", strconv.Quote(a.groupBy))
		}
	}
	return review.Review{State: state, Disposition: disposition, Note: a.note, Author: a.author, Revision: a.base + 1,
		ReviewedAt: now.UTC().Truncate(time.Second)}, nil
}

// readReviewFindings reads every finding record of the findings logs in
// dirs, supervise's or a detector's, in the order given and in log order.
func readReviewFindings(dirs []string) ([]*findingv1alpha1.FindingRecord, error) {
	var out []*findingv1alpha1.FindingRecord
	for _, dir := range dirs {
		c, err := findinglog.ReadAnyDir(dir)
		if err != nil {
			return nil, fmt.Errorf("--findings %s: %w", logName(dir), err)
		}
		for _, rec := range c.Records {
			if f := rec.GetFindingRecord(); f != nil {
				out = append(out, f)
			}
		}
	}
	return out, nil
}

// targetOf sets r's tenant, project and target from the finding a.finding
// names in findings: the finding and the verdict its last record gives, or
// its group under a.groupBy with every member it has now. A finding the logs
// do not hold is refused, and so are logs holding a finding of another
// tenant or project than it.
func targetOf(r *review.Review, a findingsReviewArgs, findings []*findingv1alpha1.FindingRecord) error {
	var last *findingv1alpha1.FindingRecord
	for _, f := range findings {
		if f.GetFinding().GetFindingId() == a.finding {
			last = f
		}
	}
	if last == nil {
		return fmt.Errorf("refused: the findings logs given hold no finding %s", strconv.Quote(a.finding))
	}
	r.Tenant, r.Project = last.GetTenantId(), last.GetProjectId()
	for _, f := range findings {
		if f.GetTenantId() != r.Tenant || f.GetProjectId() != r.Project {
			return fmt.Errorf("refused: the findings logs given hold findings of tenant %s project %s and of another; "+
				"a review reads one project's findings", r.Tenant, r.Project)
		}
	}
	if a.groupBy == "" {
		verdict, ok := review.VerdictName(last.GetFinding().GetVerdict())
		if !ok {
			return fmt.Errorf("refused: finding %s has no verdict a review records", strconv.Quote(a.finding))
		}
		r.Target = review.Target{FindingID: a.finding, Verdict: verdict}
		return nil
	}
	return groupTarget(r, a, last, findings)
}

// groupTarget sets r's target to the group of last under a.groupBy, with
// every member findings give it now.
func groupTarget(r *review.Review, a findingsReviewArgs, last *findingv1alpha1.FindingRecord, findings []*findingv1alpha1.FindingRecord) error {
	by, _ := review.ParseBy(a.groupBy)
	key, ok := review.KeyOf(by, last)
	if !ok {
		return fmt.Errorf("refused: finding %s has no %s to be grouped by", strconv.Quote(a.finding), by)
	}
	g, err := review.GroupFindings(by, r.Tenant, r.Project, findings)
	if err != nil {
		return fmt.Errorf("refused: grouping the findings: %w", err)
	}
	id := review.GroupID(by, r.Tenant, r.Project, key)
	for _, grp := range g.Groups {
		if grp.ID != id {
			continue
		}
		if len(grp.Members) > review.MaxGroupMembers {
			return fmt.Errorf("refused: group %s has %d members, and a review binds at most %d", id, len(grp.Members), review.MaxGroupMembers)
		}
		r.Target = review.Target{Group: grp}
		return nil
	}
	// GroupFindings forms a group for every finding KeyOf keys, so only a
	// disagreement between the two reaches this refusal.
	return fmt.Errorf("refused: finding %s is in no group under %s", strconv.Quote(a.finding), by)
}

// signRefusal is a refusal of the signing of a review, which says itself
// what was refused.
type signRefusal struct{ error }

func (e signRefusal) Unwrap() error { return e.error }

// errLogMade is a reviews log another writer made at the name while a
// first review was signed for a log not there yet.
var errLogMade = errors.New("refused, nothing written: another writer made the reviews log while the review was signed; write it again")

// appendReview appends to the reviews log in dir of r's tenant and project
// the line sign makes of r for its place there: the log's id and the line of
// r's target it is written over. The log is held from the place's reading to
// the append, so no other writer moves the target in between. Where nothing
// stands at dir yet, a first review is signed under a log id drawn before
// the log is made, so a refused signature makes no log.
func appendReview(dir string, r review.Review, sign func(review.Binding) ([]byte, error)) (review.Line, error) {
	first, line, err := signFirst(dir, r, sign)
	if err != nil {
		return review.Line{}, err
	}
	l, err := reviewlog.Open(reviewlog.Config{Dir: dir, Tenant: r.Tenant, Project: r.Project, LogID: first.LogID})
	if err != nil {
		return review.Line{}, fmt.Errorf("--reviews %s: %w", logName(dir), err)
	}
	written, err := signAndAppend(l, r, first, line, sign)
	head, held := l.Head(r.Target.ID())
	cerr := l.Close()
	var refusal signRefusal
	switch {
	case errors.As(err, &refusal):
		return review.Line{}, errors.Join(refusal.error, cerr)
	case errors.Is(err, errLogMade):
		return review.Line{}, errors.Join(err, cerr)
	case err == nil && cerr != nil:
		return review.Line{}, fmt.Errorf("--reviews %s: %w; the review was written", logName(dir), cerr)
	case errors.Is(err, reviewlog.ErrConflict), errors.Is(err, reviewlog.ErrUnknownBase):
		holds := "no review"
		if held {
			holds = "revision " + strconv.FormatInt(head, 10)
		}
		return review.Line{}, fmt.Errorf("refused, nothing written: %w; --base %d, and the log holds %s of %s",
			errors.Join(err, cerr), r.Revision-1, holds, r.Target.ID())
	case errors.Is(err, reviewlog.ErrSigned):
		return review.Line{}, fmt.Errorf("refused, nothing written: %w; sign the review with --key, --roster, --root-key and --roster-floor "+
			"of the log's roster", errors.Join(err, cerr))
	case errors.Is(err, reviewlog.ErrClaimed):
		return review.Line{}, fmt.Errorf("refused, nothing written: %w; write a signed review to a reviews log of its own", errors.Join(err, cerr))
	case err != nil:
		return review.Line{}, fmt.Errorf("--reviews %s: %w", logName(dir), errors.Join(err, cerr))
	}
	return written, nil
}

// signFirst is the place of revision 1 in a reviews log not made yet at dir,
// under a log id drawn now, and the line sign makes of r for it; it signs
// nothing when something stands at dir or r is no revision 1.
func signFirst(dir string, r review.Review, sign func(review.Binding) ([]byte, error)) (review.Binding, []byte, error) {
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) || r.Revision != 1 {
		return review.Binding{}, nil, nil
	}
	id, err := reviewlog.NewLogID()
	if err != nil {
		return review.Binding{}, nil, fmt.Errorf("--reviews %s: %w", logName(dir), err)
	}
	place := review.Binding{LogID: id}
	line, err := sign(place)
	return place, line, err
}

// signAndAppend appends to l the line sign makes of r for its place in l, or
// line, signed for first, when l is the log first names with the place first
// gives. A revision l would refuse is refused before sign is asked.
func signAndAppend(l *reviewlog.Log, r review.Review, first review.Binding, line []byte, sign func(review.Binding) ([]byte, error)) (review.Line, error) {
	base, err := l.Base(r.Target.ID(), r.Revision)
	if err != nil {
		return review.Line{}, err
	}
	place := review.Binding{LogID: l.Manifest().LogID, Base: base}
	switch {
	case line != nil && place != first:
		return review.Line{}, errLogMade
	case line == nil:
		if line, err = sign(place); err != nil {
			return review.Line{}, signRefusal{err}
		}
	}
	return l.Append(context.Background(), line)
}

// reviewWritten is what a written review says on standard output.
func reviewWritten(dir string, l review.Line) string {
	r := l.Review
	var b strings.Builder
	b.WriteString("review of " + targetText(r.Target) + ": revision " + strconv.FormatInt(r.Revision, 10) + " written to " + oneLine(logName(dir)) + "\n")
	b.WriteString("  state    " + stateText(r) + "\n")
	b.WriteString("  author   " + authorText(l) + "\n")
	if r.Target.Group.ID != "" {
		b.WriteString("  members  " + strconv.Itoa(len(r.Target.Group.Members)) + ", bound by " + r.Target.Group.Digest + "; a later member is not covered\n")
	} else {
		b.WriteString("  verdict  " + r.Target.Verdict + " seen\n")
	}
	return b.String()
}

func targetText(t review.Target) string {
	if t.Group.ID == "" {
		return "finding " + t.FindingID
	}
	return "group " + t.Group.ID + " (" + string(t.Group.By) + " " + oneLine(strings.Join(t.Group.Key, " ")) + ")"
}

func stateText(r review.Review) string {
	if r.Disposition != "" {
		return string(r.State) + " " + string(r.Disposition)
	}
	return string(r.State)
}

// authorText names a review's author and what vouched for it: a claim is
// labelled unauthenticated wherever it is shown.
func authorText(l review.Line) string {
	a := l.Authority
	if a.Kind == review.AuthorityRoster {
		return oneLine(a.Subject) + ", authenticated when written by " + oneLine(a.Issuer) + " serial " + strconv.FormatInt(a.RosterSerial, 10) +
			" under the review act, key " + a.KeyID
	}
	return oneLine(l.Review.Author) + ", an unauthenticated claim: --author is not verified outside a signed layout"
}
