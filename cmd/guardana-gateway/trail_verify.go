package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence/checkpoint"
	ondisk "github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/policykey"
)

const trailVerifyForm = "--export <file>... --checkpoints <file> --plane <id>=<public-key-file>... --tenant <id> --project <id>"

const (
	// maxTrailVerifyFileBytes bounds one evidence or checkpoint export,
	// which is read whole, and maxTrailVerifyBytes all of them together.
	maxTrailVerifyFileBytes = 256 << 20
	maxTrailVerifyBytes     = 1 << 30
	// exitUnsealed is a trail with events no checkpoint seals and nothing
	// worse.
	exitUnsealed = 3
)

// trailVerifyBounds are what trail verify reads within: each file's bytes,
// all files' bytes, and the verifier's totals.
type trailVerifyBounds struct {
	file, total int64
	limits      checkpoint.Limits
}

var trailVerifyDefaults = trailVerifyBounds{file: maxTrailVerifyFileBytes, total: maxTrailVerifyBytes, limits: checkpoint.DefaultLimits()}

// trailVerifyArgs is what trail verify reads: its own flags, and the
// tenant and project it shares with trail export, each given once.
type trailVerifyArgs struct {
	exports, checkpoints, planes valueList
	tenant, project              string
}

// declareTrailVerify declares trail verify's own flags on the trail
// command's set.
func declareTrailVerify(flags *flag.FlagSet) *trailVerifyArgs {
	a := &trailVerifyArgs{}
	flags.Var(&a.exports, "export", "trail verify: an evidence export `file`; repeated in chain order, the first from the start")
	flags.Var(&a.checkpoints, "checkpoints", "trail verify: the checkpoint export `file`; given once")
	flags.Var(&a.planes, "plane", "trail verify: an expected plane and the public key file its checkpoints verify under, as `id=file`; repeatable")
	return a
}

// trailVerifyOnly and trailExportOnly are the flags one of the two takes
// and the other refuses.
var (
	trailVerifyOnly = []string{"export", "checkpoints", "plane"}
	trailExportOnly = []string{"after", "limit", "max-bytes", "request", "run", "kind"}
)

// strayFlag is the first flag set on flags among names, or "".
func strayFlag(flags *flag.FlagSet, names []string) string {
	stray := ""
	flags.Visit(func(f *flag.Flag) {
		if stray == "" && slices.Contains(names, f.Name) {
			stray = f.Name
		}
	})
	return stray
}

// trailVerify judges evidence exports against a checkpoint export and
// prints one line per request, per chain fault and per plane, then a
// summary. It exits 0 when every request is verified, pruned or filtered and
// no chain has a fault; 1 on an altered or truncated request or a chain
// fault; 3 when the only finding is an unsealed request; 2 on input it
// cannot judge.
func trailVerify(flags *flag.FlagSet, a *trailVerifyArgs, tenants, projects valueList, stdout, stderr io.Writer) int {
	refuse := func(message string) int {
		writeLine(stderr, brand.Gateway+": trail verify: "+oneLine(message))
		return exitUsage
	}
	if message := trailVerifyUsage(flags, a, tenants, projects); message != "" {
		return refuse(message)
	}
	a.tenant, a.project = tenants[0], projects[0]
	in, err := trailVerifyInput(a, trailVerifyDefaults)
	if err != nil {
		return refuse(err.Error())
	}
	rep, err := checkpoint.Verify(in)
	if err != nil {
		return refuse(err.Error())
	}
	if err := printTrailVerify(stdout, rep); err != nil {
		return fail(stderr, "trail verify", fmt.Errorf("writing to standard output: %w", err))
	}
	return trailVerifyExit(rep)
}

// trailVerifyUsage is the refusal of trail verify's arguments, or "".
func trailVerifyUsage(flags *flag.FlagSet, a *trailVerifyArgs, tenants, projects valueList) string {
	if stray := strayFlag(flags, trailExportOnly); stray != "" {
		return "--" + stray + " is trail export's"
	}
	if flags.NArg() != 0 || len(a.exports) == 0 || len(a.checkpoints) != 1 || len(a.planes) == 0 ||
		len(tenants) != 1 || tenants[0] == "" || len(projects) != 1 || projects[0] == "" {
		return "takes --export at least once, --checkpoints once, --plane at least once, --tenant once, " +
			"--project once, and no argument"
	}
	return ""
}

func trailVerifyInput(a *trailVerifyArgs, b trailVerifyBounds) (checkpoint.Input, error) {
	in := checkpoint.Input{Tenant: a.tenant, Project: a.project, Planes: map[string]checkpoint.Key{}, Limits: b.limits}
	if len(a.planes) > b.limits.Planes || len(a.exports) > b.limits.Exports {
		return checkpoint.Input{}, fmt.Errorf("%w: more than %d planes or %d exports", checkpoint.ErrBound, b.limits.Planes, b.limits.Exports)
	}
	for _, p := range a.planes {
		if err := readTrailPlane(in.Planes, p); err != nil {
			return checkpoint.Input{}, err
		}
	}
	budget := b.total
	events := b.limits.Events
	for _, path := range a.exports {
		raw, err := readTrailVerifyFile("export", path, b.file, &budget)
		if err != nil {
			return checkpoint.Input{}, err
		}
		x, err := checkpointfile.ReadEvidenceExport(bytes.NewReader(raw), events)
		if err != nil {
			return checkpoint.Input{}, refusedInput("export", path, err)
		}
		events -= len(x.Events)
		in.Exports = append(in.Exports, x)
	}
	raw, err := readTrailVerifyFile("checkpoints", a.checkpoints[0], b.file, &budget)
	if err != nil {
		return checkpoint.Input{}, err
	}
	h, envs, tr, err := checkpointfile.ReadExport(bytes.NewReader(raw), b.limits.Checkpoints)
	if err == nil {
		err = wholeCheckpoints(h, tr)
	}
	if err != nil {
		return checkpoint.Input{}, refusedInput("checkpoints", a.checkpoints[0], err)
	}
	in.Checkpoints, in.HeadPruned = envs, h.PrunedBefore > 0
	return in, nil
}

// wholeCheckpoints refuses a checkpoint export that is not the log's whole:
// one written after a position, or one the log held checkpoints past. A
// fork the rest of the log holds would be left out of either.
func wholeCheckpoints(h checkpointfile.ExportHeader, tr checkpointfile.ExportTrailer) error {
	switch {
	case h.After != 0:
		return fmt.Errorf("written with after %d, not from the log's start; trail verify takes a whole export", h.After)
	case !tr.EndReached:
		return errors.New("its trailer says end_reached false: checkpoints follow it in the log; trail verify takes a whole export")
	}
	return nil
}

// readTrailPlane reads one --plane, id=file, into planes: the plane's id and the
// public key file it verifies under.
func readTrailPlane(planes map[string]checkpoint.Key, value string) error {
	id, file, ok := strings.Cut(value, "=")
	if !ok || id == "" || file == "" {
		return errors.New("--plane: not id=file")
	}
	if _, twice := planes[id]; twice {
		return fmt.Errorf("--plane: plane %s given twice", strconv.Quote(id))
	}
	pub, err := readRouteKey(file)
	if err != nil {
		return refusedInput("plane", file, err)
	}
	planes[id] = checkpoint.Key{ID: policykey.KeyID(pub), Public: pub}
	return nil
}

// readTrailVerifyFile reads one input whole, as a regular file of at most
// limit bytes, within what is left of the bound on all of them.
func readTrailVerifyFile(flagName, path string, limit int64, budget *int64) ([]byte, error) {
	raw, err := ondisk.ReadRegular(path, min(limit, *budget), 0)
	if err != nil {
		return nil, refusedInput(flagName, path, err)
	}
	*budget -= int64(len(raw))
	return raw, nil
}

func refusedInput(flagName, path string, err error) error {
	return fmt.Errorf("--%s %s: %w", flagName, strconv.Quote(path), err)
}

func printTrailVerify(w io.Writer, rep checkpoint.Report) error {
	var b strings.Builder
	counts := map[checkpoint.Verdict]int{}
	for _, r := range rep.Requests {
		counts[r.Verdict]++
		fmt.Fprintf(&b, "request %s %s sealed=%d tail=%d\n", strconv.QuoteToASCII(r.ID), r.Verdict, r.Sealed, r.Tail)
	}
	for _, f := range rep.Faults {
		fmt.Fprintf(&b, "chain %s %s", planeName(f.Plane), f.Kind)
		if f.Index > 0 {
			fmt.Fprintf(&b, " checkpoint=%d", f.Index)
		}
		if f.From > 0 {
			fmt.Fprintf(&b, " sequence=%d-%d", f.From, f.To)
		}
		b.WriteString("\n")
	}
	for _, p := range rep.Planes {
		fmt.Fprintf(&b, "plane %s checkpoints=%d lowest=%d newest=%d", planeName(p.ID), p.Checkpoints, p.Lowest, p.Newest)
		if p.Newest > 0 {
			b.WriteString(" issued_at=" + p.IssuedAt.UTC().Format(time.RFC3339Nano))
		}
		fmt.Fprintf(&b, " faults=%d\n", p.Faults)
	}
	fmt.Fprintf(&b, "summary: %d requests:", len(rep.Requests))
	for v := checkpoint.Verified; v <= checkpoint.Filtered; v++ {
		fmt.Fprintf(&b, " %s=%d", v, counts[v])
	}
	fmt.Fprintf(&b, "; %d chain faults; %d events, %d gaps, %d duplicates", len(rep.Faults), rep.Events, rep.Gaps, rep.Duplicates)
	for _, p := range rep.Planes {
		if p.Faults == 0 {
			fmt.Fprintf(&b, "; plane %s verified checkpoints %d through %d", planeName(p.ID), p.Lowest, p.Newest)
		} else {
			fmt.Fprintf(&b, "; plane %s not verified", planeName(p.ID))
		}
	}
	b.WriteString("\n")
	_, err := io.WriteString(w, b.String())
	return err
}

func planeName(id string) string {
	if id == "" {
		return "-"
	}
	return strconv.QuoteToASCII(id)
}

// verdictExit is the status one verdict asks for: 0 for verified, pruned
// and filtered, 3 for unsealed, and 1 for every other, unknown included.
func verdictExit(v checkpoint.Verdict) int {
	switch v {
	case checkpoint.Verified, checkpoint.Pruned, checkpoint.Filtered:
		return exitOK
	case checkpoint.Unsealed:
		return exitUnsealed
	}
	return exitFail
}

// trailVerifyExit is 1 on a chain fault, a request asking 1 or no plane
// judged, else 3 on a request asking 3, else 0.
func trailVerifyExit(rep checkpoint.Report) int {
	code := exitOK
	if len(rep.Faults) > 0 || len(rep.Planes) == 0 {
		return exitFail
	}
	for _, r := range rep.Requests {
		switch verdictExit(r.Verdict) {
		case exitFail:
			return exitFail
		case exitUnsealed:
			code = exitUnsealed
		}
	}
	return code
}
