package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/guardana/control/internal/notify"
)

const (
	notifyName = "notify"
	notifyForm = "--findings <dir> --state <dir> [--init] [--timeout <duration>]\n" +
		"      [--format record|notice] [--held <dir>]\n" +
		"      ([--env <name>]... -- <program> [<arg>]... |\n" +
		"       --webhook <url> [--auth-file <file>] [--hmac-file <file>])"
	notifyUsage = "takes --findings and --state once each, then -- and the program to deliver to, or --webhook"
)

const defaultNotifyTimeout = 30 * time.Second

type notifyArgs struct {
	findings, state, env, held, webhook, authFile, hmacFile valueList
	format                                                  string
	init                                                    bool
	timeout                                                 time.Duration
}

func notifyFlags(command string, out io.Writer) (*flag.FlagSet, *notifyArgs) {
	flags := commandFlags(command, out)
	a := &notifyArgs{}
	flags.Var(&a.findings, "findings", "the findings log `dir`; given once")
	flags.Var(&a.state, "state", "the state `dir`, owner-only, that names what was delivered; given once")
	flags.BoolVar(&a.init, "init", false, "start a state in a directory that holds none, delivering every alert again")
	flags.DurationVar(&a.timeout, "timeout", defaultNotifyTimeout, "how long one delivery may run before its process group is killed")
	flags.Var(&a.env, "env", "pass the variable `name` of this environment, which must be set, to the program; repeatable")
	flags.StringVar(&a.format, "format", "", "what a program is handed: record, the finding record line (the default), or notice, a notifier/v1alpha1 notice")
	flags.Var(&a.held, "held", "also deliver, as notices, the calls the approvals `dir` holds while a plane holds it; given once. "+
		"While no plane holds it, every run sends no further held notice and exits 1 with a failed line of its own naming the dir, "+
		"which a cron job can tell from a failed delivery. "+
		"Always refused as root, even when nothing else is refused; refused as a set-id process, or when the mode bits or access(2) let this account write it; "+
		"a capability such as CAP_DAC_OVERRIDE, or an ACL access(2) does not apply, can grant a write this does not see. "+
		"A held notice's tool_name and principal come from the hold's projection, which is not bound to its action digest")
	flags.Var(&a.webhook, "webhook", "post each notice to `url`, https or http to a loopback address, in place of a program; given once")
	flags.Var(&a.authFile, "auth-file", "the Authorization header's value for --webhook, read from an owner-only `file`; given once")
	flags.Var(&a.hmacFile, "hmac-file", "sign each --webhook post with the secret in an owner-only `file`; given once")
	return flags, a
}

func notifyFlagSet(command string, out io.Writer) *flag.FlagSet {
	flags, _ := notifyFlags(command, out)
	return flags
}

// notifyCommand delivers each alert of the findings log the state has not
// marked, and with --held each pending call, to the program or the webhook.
// It exits 0 when no delivery failed, 1 when one did, a held call could not
// be read, no plane held the approvals directory when it was listed or holds
// it any more, the log ends in a write no
// report closed and no writer holds, a segment of the log was pruned past
// the last one the state had read through, or the run stopped after a
// delivery was tried or the held calls were judged, and 2, printing nothing,
// on a usage error or a refusal before any delivery was tried, such as an
// approvals directory this account may write.
func notifyCommand(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runNotify(ctx, args, stdout, stderr)
}

func runNotify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	o, err := notifyOptions(args)
	if err != nil {
		return usageError(stderr, notifyName, err.Error())
	}
	// The command's own writers, so the program's output reaches the
	// operator and no pipe is left for nobody to drain.
	o.Stdout, o.Stderr = stdout, stderr
	sum, err := notify.Run(ctx, o)
	if err != nil && !notifyStarted(sum, err) {
		return usageError(stderr, notifyName, err.Error())
	}
	lines := notifyLines(sum)
	if o.HeldDir != "" {
		lines = append(lines, heldLine(sum))
	}
	if _, werr := io.WriteString(stdout, strings.Join(lines, "\n")+"\n"); werr != nil {
		return fail(stderr, notifyName, fmt.Errorf("writing to standard output: %w", werr))
	}
	if err != nil {
		return fail(stderr, notifyName, err)
	}
	if sum.Failed != 0 || sum.Unclosed != 0 || sum.PrunedUnread != 0 {
		return exitFail
	}
	return exitOK
}

// notifyOptions reads the flags before the first -- and the program and its
// arguments after it, or, with --webhook, the flags alone and the credential
// files they name; notify.Run refuses a timeout that is not above zero and a
// webhook URL it does not take.
func notifyOptions(args []string) (notify.Options, error) {
	sep := slices.Index(args, "--")
	flagArgs := args
	if sep >= 0 {
		flagArgs = args[:sep]
	}
	a, err := parseNotifyFlags(flagArgs)
	if err != nil {
		return notify.Options{}, err
	}
	o, err := notifyBase(a)
	if err != nil {
		return notify.Options{}, err
	}
	if len(a.webhook) == 1 {
		return webhookOptions(o, a, sep >= 0)
	}
	if len(a.authFile)+len(a.hmacFile) != 0 {
		return notify.Options{}, errors.New("--auth-file and --hmac-file go with --webhook")
	}
	if sep < 0 || sep == len(args)-1 {
		return notify.Options{}, errors.New("no program after --; " + notifyUsage)
	}
	o.Program, o.Args = args[sep+1], args[sep+2:]
	return o, nil
}

// parseNotifyFlags parses the flags and refuses a bare argument, a flag
// given twice that is given once, or --findings or --state missing.
func parseNotifyFlags(flagArgs []string) (*notifyArgs, error) {
	flags, a := notifyFlags(notifyName, io.Discard)
	if err := flags.Parse(flagArgs); err != nil {
		return nil, errors.New(err.Error() + "; " + notifyUsage)
	}
	once := len(a.findings) == 1 && len(a.state) == 1
	for _, v := range []valueList{a.held, a.webhook, a.authFile, a.hmacFile} {
		once = once && len(v) <= 1
	}
	if flags.NArg() != 0 || !once {
		return nil, errors.New(notifyUsage)
	}
	return a, nil
}

// notifyBase is what every delivery shares: the directories, the timeout,
// the clock, the format and the held calls, which travel only as notices.
func notifyBase(a *notifyArgs) (notify.Options, error) {
	o := notify.Options{FindingsDir: a.findings[0], StateDir: a.state[0], Init: a.init, Timeout: a.timeout, Env: a.env, Now: time.Now}
	switch a.format {
	case "", "record":
	case "notice":
		o.Format = notify.FormatNotice
	default:
		return notify.Options{}, errors.New("--format is record or notice")
	}
	if len(a.held) == 1 {
		if o.Format != notify.FormatNotice && len(a.webhook) == 0 {
			return notify.Options{}, errors.New("--held delivers notices: give --format notice, or --webhook")
		}
		o.HeldDir = a.held[0]
	}
	return o, nil
}

// webhookOptions are o posting notices to --webhook, with the Authorization
// value and the signing secret read from their files. A refusal names a file
// and never what it holds.
func webhookOptions(o notify.Options, a *notifyArgs, program bool) (notify.Options, error) {
	switch {
	case program:
		return notify.Options{}, errors.New("--webhook posts in place of a program: give one of them")
	case len(a.env) != 0:
		return notify.Options{}, errors.New("--env passes variables to a program, and --webhook runs none")
	case a.format == "record":
		return notify.Options{}, errors.New("--webhook posts notices, not record lines")
	}
	if err := distinctCredentials(a); err != nil {
		return notify.Options{}, err
	}
	w := notify.Webhook{URL: a.webhook[0]}
	if len(a.authFile) == 1 {
		raw, err := notify.ReadCredential(a.authFile[0])
		if err != nil {
			return notify.Options{}, fmt.Errorf("--auth-file: %w", err)
		}
		w.Authorization = string(raw)
	}
	if len(a.hmacFile) == 1 {
		raw, err := notify.ReadCredential(a.hmacFile[0])
		if err != nil {
			return notify.Options{}, fmt.Errorf("--hmac-file: %w", err)
		}
		w.HMACKey = raw
	}
	o.Format, o.Webhook, o.Env = notify.FormatNotice, &w, nil
	return o, nil
}

// distinctCredentials refuses an --auth-file and an --hmac-file that name
// one file, so the Authorization value a receiver sees is never the signing
// secret.
func distinctCredentials(a *notifyArgs) error {
	if len(a.authFile) != 1 || len(a.hmacFile) != 1 {
		return nil
	}
	auth, aerr := os.Lstat(a.authFile[0])
	hmac, herr := os.Lstat(a.hmacFile[0])
	if aerr == nil && herr == nil && os.SameFile(auth, hmac) {
		return fmt.Errorf("--auth-file and --hmac-file name one file, %s; the signing secret is never the Authorization value", a.hmacFile[0])
	}
	return nil
}

// notifyStarted reports whether a run that ended in err had run a program or
// judged the held calls: then what it did is printed, and the status is not
// the one that says nothing happened. A mark that failed and a run
// interrupted both follow a program's start without counting it.
func notifyStarted(sum notify.Summary, err error) bool {
	return sum.Delivered+sum.Failed > 0 || sum.HeldRead || errors.Is(err, notify.ErrMark) || errors.Is(err, context.Canceled)
}

// heldLine counts the held calls left alone, or says they were never
// judged, so a run that stopped before them never reads as one that found
// nothing due.
func heldLine(sum notify.Summary) string {
	if !sum.HeldRead {
		return "held: not judged"
	}
	return fmt.Sprintf("held: %d answered, %d expired, %d gone, left alone", sum.Answered, sum.Expired, sum.Gone)
}

// notifyLines names each failed delivery by its key and why, never by what
// the record holds, then counts what the run did.
func notifyLines(sum notify.Summary) []string {
	var out []string
	for _, f := range sum.Failures {
		out = append(out, "failed "+oneLine(f.Key)+": "+oneLine(f.Err.Error()))
	}
	if sum.Unclosed != 0 {
		out = append(out, fmt.Sprintf("unclosed: %d bytes after the last write a report closed, and no writer holds the log", sum.Unclosed))
	}
	if sum.Pruned != 0 {
		out = append(out, fmt.Sprintf("pruned: %d segment(s) of the log, whose alerts were not read", sum.Pruned))
	}
	return append(out, fmt.Sprintf("%d delivered, %d already delivered, %d failed, %d inform left",
		sum.Delivered, sum.AlreadyDelivered, sum.Failed, sum.Inform))
}
