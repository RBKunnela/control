package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/guardana/control/internal/brand"
	ondisk "github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/pause"
	"github.com/guardana/control/internal/pause/signedpause"
	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/policystate"
	"github.com/guardana/control/internal/trust"
)

// The names these commands report themselves under, and how the help spells
// what follows them. The add form is cut in three lines because a help line
// wider than a terminal wraps and reads as two commands.
const (
	pauseInitName      = "pause init"
	pauseAddName       = "pause add"
	pauseRemoveName    = "pause remove"
	pauseSignName      = "pause sign"
	pauseListName      = "pause list"
	pauseFloorInitName = "pause floor init"
	pauseInitForm      = "--tenant <t> --project <p> [--key <k> --plane-id <id>\n      [--serial <n>]] <file>"
	pauseSignForm      = "--key <k> --roster <f> --root-key <f> --plane-id <id> <file>"
	pauseAddForm       = "(--global | --provider <p> [--action <k> [--name <n>]]\n      | --run <id> | --agent <id> | --principal <id>) [--reason <r>]\n      [--key <k> --roster <f> --root-key <f>] <f>"
	pauseRemoveForm    = "[--key <k> --roster <f> --root-key <f>] <file> <id>"
	pauseFloorInitForm = "--tenant <t> --project <p> <dir>"
)

// pauseAuthority is what the help and docs/reference/cli.md both say about
// who may pause: the file's permissions, and under the signed authority an
// operator's signature over the whole file.
const pauseAuthority = "Write access to the pause file is the authority to pause a call and to lift a pause;\n" +
	"under approvals.authority signed, only a pause file signed with an operator's --key counts.\n" +
	"pause sign signs a signed file's entries again for --plane-id at the next serial, a version 3\n" +
	"file's included; run again, it signs them again one serial higher. A version 3 file names no\n" +
	"plane, so it is signed for --plane-id whichever plane it came from: sign only this plane's file."

// pauseLockWait bounds how long a writer waits for another writer's lock on
// the pause file's directory and, for a signed write, for any lock of the
// file. A running plane never takes either.
const pauseLockWait = 10 * time.Second

// keyFlag declares --key, the operator key a signed pause file is signed
// with.
func keyFlag(flags *flag.FlagSet) *string {
	return flags.String("key", "", "the operator's private key file, which signs the whole pause file for a plane under the signed authority")
}

// pauseSignFlags is what a signed write of an existing file is told: the
// operator's key, and the roster and its trust root that the file it starts
// from is judged against.
type pauseSignFlags struct{ key, roster, rootKey *string }

func pauseSignFlagsOf(flags *flag.FlagSet) pauseSignFlags {
	return pauseSignFlags{
		key:     keyFlag(flags),
		roster:  flags.String("roster", "", "the plane's trust.roster, which the signed file a write starts from has to be signed under"),
		rootKey: flags.String("root-key", "", "the plane's trust.root_public_key, which the roster has to verify under"),
	}
}

// problem says what is wrong with the flags together: --roster and
// --root-key go with --key, and a signed write needs both.
func (f pauseSignFlags) problem() string {
	switch {
	case *f.key == "" && *f.roster+*f.rootKey != "":
		return "--roster and --root-key judge a signed write, with --key"
	case *f.key != "" && (*f.roster == "" || *f.rootKey == ""):
		return "a signed write names --roster and --root-key, the plane's, to judge the file it starts from"
	}
	return ""
}

// pauseSigner reads the operator key at path into the signer a signed write
// signs with, judging the file a write starts from against the roster at
// roster, verified under the trust root at rootKey and usable now, rather
// than signing again entries no roster key signed; note names that roster.
// The key is kept for the command's life and cleared by release.
func pauseSigner(path, roster, rootKey string, note *rosterNote) (pause.Signer, func(), error) {
	var doc trust.Document
	if roster != "" {
		var err error
		if doc, err = readRoster(roster, rootKey, note); err != nil {
			return pause.Signer{}, nil, err
		}
	}
	key, err := policykey.ReadPrivate(path)
	if err != nil {
		return pause.Signer{}, nil, fmt.Errorf("--key: %w", err)
	}
	s := pause.Signer{KeyID: policykey.KeyID(publicHalf(key)), Sign: func(payloadType string, body []byte) ([]byte, error) {
		return bundle.SignBytesAs(payloadType, body, key)
	}}
	if roster != "" {
		s.Accept = func(f pause.Signed) error {
			_, err := signedpause.Vouched(doc, f)
			return err
		}
	}
	return s, func() { clear(key) }, nil
}

// rosterNote says on standard error which roster a command judged with. The
// judgement is a pre-check without the plane's floor: the plane judges every
// signed file again with its own roster (ADR-0076). runs check-token's
// answer is final, so it judges only with the roster the plane's floor holds.
type rosterNote struct {
	w       io.Writer
	command string
	said    string
}

// judged writes the line for doc, once for each roster the command reads.
// The expiry is the document's own, never the clock's.
func (n *rosterNote) judged(doc trust.Document) {
	if n == nil {
		return
	}
	line := fmt.Sprintf("%s: %s: judged with roster %s serial %d, expires %s", brand.CLI, n.command,
		oneLine(doc.ID()), doc.Serial(), doc.ExpiresAt().UTC().Format(time.RFC3339))
	if line != n.said {
		n.said = line
		writeLine(n.w, line)
	}
}

// unread writes that the record of run id is there but was not read, and
// why, so a connection that names it and reads as of unknown run says why.
func (n *rosterNote) unread(id string, err error) {
	if n == nil {
		return
	}
	writeLine(n.w, fmt.Sprintf("%s: %s: run %s: its record was not read: %s", brand.CLI, n.command, id, oneLine(err.Error())))
}

// readRoster reads the roster file at path and verifies it under the root
// key at rootKey, usable now, and tells note which roster it took.
func readRoster(path, rootKey string, note *rosterNote) (trust.Document, error) {
	return readRosterAt(path, rootKey, note, time.Now())
}

// readRosterAt is readRoster with the roster usable at now.
func readRosterAt(path, rootKey string, note *rosterNote, now time.Time) (trust.Document, error) {
	root, err := readPublicKey("--root-key", rootKey)
	if err != nil {
		return trust.Document{}, err
	}
	raw, err := ondisk.ReadRegular(path, trust.MaxFileBytes, 0)
	if err != nil {
		return trust.Document{}, fmt.Errorf("--roster: %w", err)
	}
	env, err := trust.ParseFile(raw)
	if err != nil {
		return trust.Document{}, fmt.Errorf("--roster: %w", err)
	}
	doc, err := trust.VerifyDocument(env, root)
	if err == nil {
		err = doc.UsableAt(now)
	}
	if err != nil {
		return trust.Document{}, fmt.Errorf("--roster: %w", err)
	}
	note.judged(doc)
	return doc, nil
}

// signedLine is what a signed write says it signed, on standard error.
func signedLine(command string, d pause.SignedDocument) string {
	ids := make([]string, 0, len(d.Entries))
	for _, e := range d.Entries {
		ids = append(ids, oneLine(e.ID))
	}
	return fmt.Sprintf("%s: %s: signed serial %d for plane %s tenant %s project %s of %s, %d entry(ies): %s", brand.CLI, command,
		d.Serial, oneLine(d.PlaneID), oneLine(d.Tenant), oneLine(d.Project), oneLine(d.File), len(ids), strings.Join(ids, " "))
}

// pauseHint is what an operator does about a write the file's signing
// refused: a signed file takes only a signed write, and an unsigned one is
// made signed by a new file.
func pauseHint(err error) error {
	switch {
	case errors.Is(err, pause.ErrSigned):
		return fmt.Errorf("%w; sign the change with --key <operator key file>", err)
	case errors.Is(err, pause.ErrUnsigned):
		return fmt.Errorf("%w; a signed pause file starts with pause init --key", err)
	case errors.Is(err, pause.ErrNotVouched), errors.Is(err, pause.ErrOtherFile):
		return fmt.Errorf("%w; nothing was signed: someone without a roster key may have written the file, so read it and start a new one with pause init --key above the plane's floor", err)
	}
	return err
}

// scopeFlags is what pause add is told about the calls to pause.
type scopeFlags struct {
	global                         bool
	provider, action, name, reason string
	run, agent, principal          string
	sign                           pauseSignFlags
}

func pauseAddFlags(command string, out io.Writer) (*flag.FlagSet, *scopeFlags) {
	flags := commandFlags(command, out)
	var s scopeFlags
	flags.BoolVar(&s.global, "global", false, "pause every call")
	flags.StringVar(&s.provider, "provider", "", "the upstream, by its configured name, whose calls to pause")
	flags.StringVar(&s.action, "action", "", "tool, prompt or resource: pause only calls of this kind to the provider")
	flags.StringVar(&s.name, "name", "", "the tool, by the name the plane routes by; a prompt or a resource is paused by its provider only")
	flags.StringVar(&s.run, "run", "", "the opened run whose calls to pause, or the root whose every run to pause")
	flags.StringVar(&s.agent, "agent", "", "the agent, as the listener's configuration names it, whose calls to pause")
	flags.StringVar(&s.principal, "principal", "", "the principal, as the listener's configuration (without an authenticator) or the token file names it, whose calls to pause")
	flags.StringVar(&s.reason, "reason", "", "why, for whoever lifts the pause; it decides nothing")
	s.sign = pauseSignFlagsOf(flags)
	return flags, &s
}

func pauseAddFlagSet(command string, out io.Writer) *flag.FlagSet {
	flags, _ := pauseAddFlags(command, out)
	return flags
}

func pauseRemoveFlags(command string, out io.Writer) (*flag.FlagSet, pauseSignFlags) {
	flags := commandFlags(command, out)
	return flags, pauseSignFlagsOf(flags)
}

func pauseRemoveFlagSet(command string, out io.Writer) *flag.FlagSet {
	flags, _ := pauseRemoveFlags(command, out)
	return flags
}

func pauseFloorInitFlags(command string, out io.Writer) (*flag.FlagSet, *string, *string) {
	flags := commandFlags(command, out)
	tenant := flags.String("tenant", "", "the plane's tenant_id")
	project := flags.String("project", "", "the plane's project_id")
	return flags, tenant, project
}

func pauseFloorInitFlagSet(command string, out io.Writer) *flag.FlagSet {
	flags, _, _ := pauseFloorInitFlags(command, out)
	return flags
}

// scope reads the one scope the flags name, or says why they name none or
// more than one. The values themselves are judged by internal/pause.
func (s scopeFlags) scope() (pause.Scope, string) {
	if scope, problem, ok := s.identityScope(); ok {
		return scope, problem
	}
	switch {
	case s.global && s.provider == "" && s.action == "" && s.name == "":
		return pause.Scope{Kind: pause.ScopeGlobal}, ""
	case s.global, s.provider == "":
		return pause.Scope{}, oneScope
	case s.action == "" && s.name != "":
		return pause.Scope{}, "--name names a tool, and needs --action tool"
	case s.action == "":
		return pause.Scope{Kind: pause.ScopeProvider, Provider: s.provider}, ""
	}
	return pause.Scope{Kind: pause.ScopeAction, Provider: s.provider, Action: s.action, Name: s.name}, ""
}

const oneScope = "names one scope: --global, --provider <name>, --action <kind> with --provider <name>, --run <id>, --agent <id> or --principal <id>"

// identityScope is the run, agent or principal scope the flags name, or why
// they name it beside another; ok is false when they name none of the three.
func (s scopeFlags) identityScope() (pause.Scope, string, bool) {
	kind, id, named := s.identity()
	switch {
	case named == 0:
		return pause.Scope{}, "", false
	case named > 1 || s.global || s.provider+s.action+s.name != "":
		return pause.Scope{}, oneScope, true
	}
	return pause.Scope{Kind: kind, ID: id}, "", true
}

// identity is the run, agent or principal scope the flags name, and how many
// of the three they set. An empty value is no scope, as for --provider.
func (s scopeFlags) identity() (pause.ScopeKind, string, int) {
	var kind pause.ScopeKind
	var id string
	named := 0
	for _, f := range []struct {
		kind pause.ScopeKind
		id   string
	}{{pause.ScopeRun, s.run}, {pause.ScopeAgent, s.agent}, {pause.ScopePrincipal, s.principal}} {
		if f.id != "" {
			kind, id, named = f.kind, f.id, named+1
		}
	}
	return kind, id, named
}

// pauseAddCommand adds one entry under an id it draws itself and prints that
// id alone, which is what pause remove takes. With --key it signs the whole
// file at the next serial.
func pauseAddCommand(args []string, stdout, stderr io.Writer) int {
	flags, s := pauseAddFlags(pauseAddName, stderr)
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	if flags.NArg() != 1 {
		return usageError(stderr, pauseAddName, "takes the pause file, with every flag before it")
	}
	scope, problem := s.scope()
	if problem == "" {
		problem = s.sign.problem()
	}
	if problem != "" {
		return usageError(stderr, pauseAddName, problem)
	}
	e := pause.Entry{ID: rand.Text(), Scope: scope, CreatedAt: time.Now().UTC(), Reason: s.reason}
	if err := e.Check(); err != nil {
		return fail(stderr, pauseAddName, fmt.Errorf("the entry: %w", err))
	}
	err := writePause(pauseAddName, s.sign, stderr, func(ctx context.Context, signer *pause.Signer) (pause.SignedDocument, error) {
		if signer == nil {
			return pause.SignedDocument{}, pause.Add(ctx, flags.Arg(0), e)
		}
		return pause.AddSigned(ctx, flags.Arg(0), e, *signer)
	})
	if err != nil {
		return fail(stderr, pauseAddName, err)
	}
	return report(stdout, stderr, pauseAddName, e.ID)
}

func pauseRemoveCommand(args []string, stdout, stderr io.Writer) int {
	flags, sign := pauseRemoveFlags(pauseRemoveName, stderr)
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	if flags.NArg() != 2 {
		return usageError(stderr, pauseRemoveName, "takes the pause file and the id of the entry to remove, with every flag before them")
	}
	if problem := sign.problem(); problem != "" {
		return usageError(stderr, pauseRemoveName, problem)
	}
	path, id := flags.Arg(0), flags.Arg(1)
	err := writePause(pauseRemoveName, sign, stderr, func(ctx context.Context, signer *pause.Signer) (pause.SignedDocument, error) {
		if signer == nil {
			return pause.SignedDocument{}, pause.Remove(ctx, path, id)
		}
		return pause.RemoveSigned(ctx, path, id, *signer)
	})
	if err != nil {
		return fail(stderr, pauseRemoveName, err)
	}
	return report(stdout, stderr, pauseRemoveName, "removed "+oneLine(id))
}

// writePause runs write under the writers' lock wait, with the signer sign
// makes, or none where it names no key, and says on stderr what a signed
// write signed.
func writePause(command string, sign pauseSignFlags, stderr io.Writer, write func(context.Context, *pause.Signer) (pause.SignedDocument, error)) error {
	var signer *pause.Signer
	if *sign.key != "" {
		s, release, err := pauseSigner(*sign.key, *sign.roster, *sign.rootKey, &rosterNote{w: stderr, command: command})
		if err != nil {
			return err
		}
		defer release()
		signer = &s
	}
	ctx, cancel := context.WithTimeout(context.Background(), pauseLockWait)
	defer cancel()
	signed, err := write(ctx, signer)
	if err != nil {
		return pauseHint(err)
	}
	if signer != nil {
		writeLine(stderr, signedLine(command, signed))
	}
	return nil
}

// pauseFloorInitCommand makes a directory the pause floor of a plane of one
// tenant and project, with no serial yet, and never replaces one.
func pauseFloorInitCommand(args []string, stdout, stderr io.Writer) int {
	flags, tenant, project := pauseFloorInitFlags(pauseFloorInitName, stderr)
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	if flags.NArg() != 1 || *tenant == "" || *project == "" {
		return usageError(stderr, pauseFloorInitName, "takes --tenant and --project, then one directory, with every flag before it")
	}
	ctx, cancel := context.WithTimeout(context.Background(), floorLockWait)
	defer cancel()
	if err := policystate.InitPause(ctx, flags.Arg(0), *tenant, *project); err != nil {
		return fail(stderr, pauseFloorInitName, err)
	}
	return writeFloorLines(stdout, stderr, pauseFloorInitName,
		"tenant: "+oneLine(*tenant)+"\nproject: "+oneLine(*project)+"\nfloor: no serial\n", "the floor file was made as asked")
}

// pauseListCommand prints one line per entry, reason included: the reason is
// for the operator, and this is the operator's own view of the file. The file
// is read with every check a plane's read makes of the file itself, so
// whatever refuses it here a plane refuses too, and it says so. A file listed
// here may still be refused by a plane: an unsigned file by a plane of
// another tenant or project or under signed, a signed file by another plane
// or one whose roster does not take it, which this cannot judge. The first
// line names the tenancy for that reason.
func pauseListCommand(args []string, stdout, stderr io.Writer) int {
	doc, err := pause.List(args[0])
	if err != nil {
		return fail(stderr, pauseListName, fmt.Errorf("%w; a plane reading this file blocks every call", err))
	}
	var b strings.Builder
	if h := doc.Signed; h != nil {
		fmt.Fprintf(&b, "signed by key %s for plane %s tenant %s project %s at serial %d; the plane checks the signature, this listing does not\n",
			oneLine(h.KeyID), oneLine(h.PlaneID), oneLine(h.Tenant), oneLine(h.Project), h.Serial)
	} else {
		fmt.Fprintf(&b, "for tenant %s project %s; a plane of another tenant or project, or under signed, reads this file as unknown\n",
			oneLine(doc.Tenant), oneLine(doc.Project))
	}
	if len(doc.Entries) == 0 {
		return report(stdout, stderr, pauseListName, b.String()+"no entries")
	}
	for _, e := range doc.Entries {
		fmt.Fprintf(&b, "%s %s created %s reason %s\n", oneLine(e.ID), oneLine(scopeText(e.Scope)),
			e.CreatedAt.UTC().Format(time.RFC3339), oneLine(strconv.Quote(e.Reason)))
	}
	return report(stdout, stderr, pauseListName, strings.TrimSuffix(b.String(), "\n"))
}

// scopeText is a scope as a listing prints it.
func scopeText(s pause.Scope) string {
	switch s.Kind {
	case pause.ScopeGlobal:
		return "global"
	case pause.ScopeProvider:
		return "provider " + s.Provider
	case pause.ScopeRun, pause.ScopeAgent, pause.ScopePrincipal:
		return string(s.Kind) + " " + s.ID
	}
	if s.Name == "" {
		return s.Action + " " + s.Provider
	}
	return s.Action + " " + s.Provider + "/" + s.Name
}

// report writes a command's result to stdout. A write that fails is a
// failure; for a command that writes the pause file it also says the change
// was made all the same.
func report(stdout, stderr io.Writer, command, text string) int {
	if _, err := io.WriteString(stdout, text+"\n"); err != nil {
		if command != pauseListName {
			err = fmt.Errorf("%w; the pause file was changed as asked", err)
		}
		return fail(stderr, command, fmt.Errorf("writing to standard output: %w", err))
	}
	return exitOK
}
