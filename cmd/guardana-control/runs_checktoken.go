package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/observe"
	"github.com/guardana/control/internal/runs"
	"github.com/guardana/control/internal/runs/signedruns"
)

const (
	runsCheckTokenName = "runs check-token"
	runsCheckTokenForm = "--dir <runs> --tenant <t> --project <p>\n      [--roster <file> --root-key <file> --roster-id <id> --floor-dir <dir>]" //nolint:gosec // G101: a usage line, which holds no credential
	// maxHelperLine bounds a request line without its newline. A request is
	// a run id and a secret, 80 bytes and 240 with every byte escaped, so a
	// longer line is no request, and the bound keeps it from being buffered.
	maxHelperLine = 4 << 10
)

// checkTokenStdin is where the proxy writes its requests; a test sets it.
var checkTokenStdin io.Reader = os.Stdin

// checkTokenPlaneOwned lets the check read a records/ its own account owns.
// Only a test sets it, where one account owns every directory.
var checkTokenPlaneOwned = false

// checkTokenArgs is the runs directory and the tenant and project every good
// token's run belongs to, with the roster, its trust root, its id and the
// plane's authority floor directory for a signed layout.
type checkTokenArgs struct {
	dir                                                  string
	tenant, project, roster, rootKey, rosterID, floorDir valueList
}

func runsCheckTokenFlags(command string, out io.Writer) (*flag.FlagSet, *checkTokenArgs) {
	flags := commandFlags(command, out)
	a := &checkTokenArgs{}
	flags.StringVar(&a.dir, "dir", "", "the runs `dir`ectory, read and never written")
	flags.Var(&a.tenant, "tenant", "the tenant a good token's run belongs to; given once")
	flags.Var(&a.project, "project", "the project a good token's run belongs to; given once")
	flags.Var(&a.roster, "roster", "for a signed --dir: the plane's trust.roster `file`, which every record read has to be signed under")
	flags.Var(&a.rootKey, "root-key", "for a signed --dir: the plane's trust.root_public_key `file`, which the roster has to verify under")
	flags.Var(&a.rosterID, "roster-id", "for a signed --dir: the plane's trust.roster_id, the one roster `id` taken")
	flags.Var(&a.floorDir, "floor-dir", "for a signed --dir: the plane's trust.floor_dir, read and never written; only the roster its floor holds is taken")
	return flags, a
}

func runsCheckTokenFlagSet(command string, out io.Writer) *flag.FlagSet {
	flags, _ := runsCheckTokenFlags(command, out)
	return flags
}

// runsCheckTokenCommand is a proxy's basic authentication helper: it answers
// each request line on standard input until its end, and exits 2 on its flags
// before it reads one.
func runsCheckTokenCommand(args []string, stdout, stderr io.Writer) int {
	flags, a := runsCheckTokenFlags(runsCheckTokenName, stderr)
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	if msg := a.refusal(flags.NArg()); msg != "" {
		return usageError(stderr, runsCheckTokenName, msg)
	}
	return checkTokens(context.Background(), a, checkTokenStdin, time.Now, stdout, stderr)
}

// refusal is what is wrong with the flags, or empty.
func (a *checkTokenArgs) refusal(nargs int) string {
	switch {
	case nargs != 0:
		return "takes no arguments; the runs directory is --dir"
	case a.dir == "":
		return "--dir is required"
	case !givenOnce(a.tenant) || !givenOnce(a.project):
		return "--tenant and --project are each required once"
	}
	return a.signedRefusal()
}

// givenOnce reports whether a flag was given once, with a value.
func givenOnce(l valueList) bool { return len(l) == 1 && l[0] != "" }

// checkTokens answers one line on stdout for each request line in, in the
// basic authentication helper protocol of a proxy that sends one request at
// a time: OK for a good token, ERR for one refused or a line that is not a
// request or is over maxHelperLine, and BH where the token could not be
// judged. Nothing of a request but a well-formed run id is written anywhere. It returns 0 at the end of in and 1 when in or stdout fails.
func checkTokens(ctx context.Context, a *checkTokenArgs, in io.Reader, clock func() time.Time, stdout, stderr io.Writer) int {
	h := &tokenHelper{a: a, clock: clock, stderr: stderr}
	br := bufio.NewReaderSize(in, maxHelperLine+1)
	for {
		line, over, err := readHelperLine(br)
		switch {
		case err != nil && !errors.Is(err, io.EOF):
			return fail(stderr, runsCheckTokenName, fmt.Errorf("reading standard input: %w", err))
		case err != nil && len(line) == 0 && !over:
			return exitOK
		}
		if _, werr := io.WriteString(stdout, h.answer(ctx, line, over)+"\n"); werr != nil {
			return fail(stderr, runsCheckTokenName, fmt.Errorf("writing to standard output: %w", werr))
		}
		if err != nil {
			return exitOK
		}
	}
}

// readHelperLine reads one line without its newline, or reports it over the
// bound and reads past its end. The line is valid until the next read.
func readHelperLine(br *bufio.Reader) ([]byte, bool, error) {
	line, err := br.ReadSlice('\n')
	if !errors.Is(err, bufio.ErrBufferFull) {
		return bytes.TrimSuffix(line, []byte("\n")), false, err
	}
	for errors.Is(err, bufio.ErrBufferFull) {
		_, err = br.ReadSlice('\n')
	}
	return nil, true, err
}

// parseHelperLine reads a request line: a user and the run's secret, each
// URL-escaped, separated by one space. The user is the run id half of the
// token, so it holds no separator.
func parseHelperLine(line string) (user, secret string, ok bool) {
	u, p, found := strings.Cut(line, " ")
	if !found || u == "" || p == "" || strings.Contains(p, " ") {
		return "", "", false
	}
	user, err := url.PathUnescape(u)
	if err != nil {
		return "", "", false
	}
	secret, err = url.PathUnescape(p)
	if err != nil || strings.Contains(user, ".") {
		return "", "", false
	}
	return user, secret, true
}

// tokenHelper answers the requests of one run of the helper.
type tokenHelper struct {
	a      *checkTokenArgs
	clock  func() time.Time
	stderr io.Writer
	// note names on stderr the roster a signed layout is judged by, once
	// for each roster read.
	note  *rosterNote
	taken takenRoster
}

// answer is the reply to one request line, the clock read once for a
// request that reaches the runs directory.
func (h *tokenHelper) answer(ctx context.Context, line []byte, over bool) string {
	if over {
		h.say(fmt.Sprintf("a request line is over %d bytes", maxHelperLine))
		return "ERR"
	}
	user, secret, ok := parseHelperLine(string(line))
	if !ok {
		h.say("a request line is not a run id and a secret, each URL-escaped, with one space between")
		return "ERR"
	}
	answer, err := h.check(ctx, user+"."+secret, h.clock())
	switch answer {
	case runs.AnswerGood:
		return "OK"
	case runs.AnswerBad:
		h.refused(user, err)
		return "ERR"
	}
	h.refused(user, err)
	return "BH"
}

// check judges token through a handle opened for this request alone, so
// every answer reads the directory as it stands.
func (h *tokenHelper) check(ctx context.Context, token string, now time.Time) (runs.Answer, error) {
	c, err := h.open(now)
	if err != nil {
		return runs.AnswerUnknown, err
	}
	answer, err := c.Check(ctx, token, h.a.tenant[0], h.a.project[0], now)
	if cerr := c.Close(); cerr != nil {
		return runs.AnswerUnknown, errors.Join(err, cerr)
	}
	return answer, err
}

// errUnsignedRoster is a roster given for a directory that is not signed.
var errUnsignedRoster = errors.New("--roster, --root-key, --roster-id and --floor-dir judge a signed runs directory, and this one is not")

// open opens the runs directory: an unsigned one as a plane opens it, and a
// signed layout judged by the roster usable at now that the plane's floor
// holds, for the tenant and project asked.
func (h *tokenHelper) open(now time.Time) (*runs.Checker, error) {
	c, err := runs.OpenChecker(h.a.dir)
	switch {
	case err == nil && len(h.a.roster) != 0:
		return nil, errors.Join(errUnsignedRoster, c.Close())
	case err == nil:
		return c, nil
	case !errors.Is(err, runs.ErrLayout):
		return nil, err
	case len(h.a.roster) == 0:
		return nil, fmt.Errorf("%w: a signed runs directory is read with --roster, --root-key, --roster-id and --floor-dir", runs.ErrUnjudged)
	}
	if h.note == nil {
		h.note = &rosterNote{w: h.stderr, command: runsCheckTokenName}
	}
	doc, err := h.takeRoster(now)
	if err != nil {
		return nil, err
	}
	j := signedruns.Roster{Document: doc, Tenant: h.a.tenant[0], Project: h.a.project[0]}
	return runs.OpenSignedChecker(h.a.dir, runs.SignedOptions{Judge: j, PlaneOwned: checkTokenPlaneOwned})
}

// refused writes why a token was not good, naming its run only where the
// user is a run id: anything else in that field may be a secret.
func (h *tokenHelper) refused(user string, err error) {
	if err == nil {
		err = errors.New("no cause given")
	}
	msg := oneLine(err.Error())
	if observe.ValidRunID(user) {
		msg = "run " + user + ": " + msg
	}
	h.say(msg)
}

// say writes one line to stderr.
func (h *tokenHelper) say(msg string) {
	writeLine(h.stderr, brand.CLI+": "+runsCheckTokenName+": "+msg)
}
