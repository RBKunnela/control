package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strconv"

	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/gatewayconfig"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/policystate"
)

// The names these commands report themselves under, and how the help spells
// what follows them. Each form takes a second line: with every flag spelled
// it is wider than a terminal.
const (
	stateInitName  = "policy state init"
	stateResetName = "policy state reset"
	stateInitForm  = "--kind plane|signer|route|checkpoint|detector\n      (--bundle-id <id> | --route-id <id> | --plane-id <id> --tenant <id> --project <id>\n      | --detector-id <id> --tenant <id> --project <id>) <dir>"
	stateResetForm = "--kind plane|signer|detector --reason <text>\n" +
		"      (--bundle-id <id> (--empty | --serial <n> --digest <d> --issued-at <t>)\n" +
		"      | --detector-id <id> --tenant <id> --project <id>\n" +
		"        (--empty | --serial <n> --digest <d> --sequence <n>)) <dir>"
)

// floorAuthority is what the help and docs/reference/cli.md both say about
// who may lower a floor.
const floorAuthority = "Write access to a floor directory is the authority to lower its floors;\n" +
	"policy state reset is the one way that records why."

// stateFlagValues is what the state commands are told.
type stateFlagValues struct {
	kind, bundleID, routeID  string
	planeID, tenant, project string
	detectorID               string
	empty                    bool
	serial, sequence         int64
	digest, issuedAt, reason string
}

// stateFlags is the flags both state commands take: whose floors, and the
// bundle id.
func stateFlags(command string, out io.Writer, kinds string) (*flag.FlagSet, *stateFlagValues) {
	flags := commandFlags(command, out)
	var v stateFlagValues
	flags.StringVar(&v.kind, "kind", "", kinds+": whose floors the directory keeps")
	flags.StringVar(&v.bundleID, "bundle-id", "", "the bundle id whose floor this is")
	return flags, &v
}

func stateInitFlags(command string, out io.Writer) (*flag.FlagSet, *stateFlagValues) {
	flags, v := stateFlags(command, out, "plane, signer, route, checkpoint or detector")
	flags.StringVar(&v.routeID, "route-id", "", "the route id whose floor this is, with --kind route")
	flags.StringVar(&v.planeID, "plane-id", "", "the plane_id whose checkpoints the floor counts, with --kind checkpoint")
	flags.StringVar(&v.detectorID, "detector-id", "", "the detector whose descriptor and batches the floor counts, with --kind detector")
	flags.StringVar(&v.tenant, "tenant", "", "the tenant of the plane's checkpoints or the detector's findings, with --kind checkpoint or detector")
	flags.StringVar(&v.project, "project", "", "the project of the plane's checkpoints or the detector's findings, with --kind checkpoint or detector")
	return flags, v
}

func stateResetFlags(command string, out io.Writer) (*flag.FlagSet, *stateFlagValues) {
	flags, v := stateFlags(command, out, "plane, signer or detector")
	flags.StringVar(&v.detectorID, "detector-id", "", "the detector whose floor this is, with --kind detector")
	flags.StringVar(&v.tenant, "tenant", "", "the tenant of the detector's findings, with --kind detector")
	flags.StringVar(&v.project, "project", "", "the project of the detector's findings, with --kind detector")
	flags.BoolVar(&v.empty, "empty", false, "set the floor to hold no serial, and with --kind detector no batch sequence")
	flags.Int64Var(&v.serial, "serial", 0, "the serial the floor is set to, of a bundle or with --kind detector of a descriptor")
	flags.StringVar(&v.digest, "digest", "", "the digest of the bundle or the descriptor at that serial")
	flags.StringVar(&v.issuedAt, "issued-at", "", "the floor's issuedAt, YYYY-MM-DDTHH:MM:SSZ")
	flags.Int64Var(&v.sequence, "sequence", 0, "the last batch sequence the floor counts as accepted, with --kind detector")
	flags.StringVar(&v.reason, "reason", "", "why, recorded in the floor file with the floor it replaces")
	return flags, v
}

func stateInitFlagSet(command string, out io.Writer) *flag.FlagSet {
	flags, _ := stateInitFlags(command, out)
	return flags
}

func stateResetFlagSet(command string, out io.Writer) *flag.FlagSet {
	flags, _ := stateResetFlags(command, out)
	return flags
}

// parseStateFlags parses args, requires each flag named in required and one
// argument, the directory, and returns which flags were given. On a refusal
// it has written the diagnostic, and the status it returns is not exitOK.
func parseStateFlags(flags *flag.FlagSet, command string, args []string, stderr io.Writer, required ...string) (map[string]bool, int) {
	if err := flags.Parse(args); err != nil {
		return nil, exitUsage
	}
	if flags.NArg() != 1 {
		return nil, usageError(stderr, command, "takes the floor directory, with every flag before it")
	}
	given := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { given[f.Name] = true })
	for _, name := range required {
		if !given[name] {
			return nil, usageError(stderr, command, "--"+name+" is missing")
		}
	}
	return given, exitOK
}

// stateInitCommand gives a bundle id, or with --kind route a route id, its
// floor file holding no serial yet, and never replaces one.
func stateInitCommand(args []string, stdout, stderr io.Writer) int {
	flags, v := stateInitFlags(stateInitName, stderr)
	given, status := parseStateFlags(flags, stateInitName, args, stderr, "kind")
	if status != exitOK {
		return status
	}
	switch policystate.Kind(v.kind) {
	case policystate.KindRoute:
		return stateInitRoute(flags.Arg(0), v.routeID, given, stdout, stderr)
	case policystate.KindCheckpoint:
		return stateInitCheckpoint(flags.Arg(0), v, given, stdout, stderr)
	case policystate.KindDetector:
		return stateInitDetector(flags.Arg(0), v, given, stdout, stderr)
	}
	switch {
	case given["detector-id"]:
		return usageError(stderr, stateInitName, "--detector-id names a detector's floor, with --kind detector")
	case given["plane-id"] || given["tenant"] || given["project"]:
		return usageError(stderr, stateInitName, "--plane-id, --tenant and --project name a checkpoint floor, with --kind checkpoint")
	case given["route-id"]:
		return usageError(stderr, stateInitName, "--route-id names a route's floor, with --kind route")
	case !given["bundle-id"]:
		return usageError(stderr, stateInitName, "--bundle-id is missing")
	}
	ctx, cancel := context.WithTimeout(context.Background(), floorLockWait)
	defer cancel()
	if err := policystate.Init(ctx, flags.Arg(0), policystate.Kind(v.kind), v.bundleID); err != nil {
		return fail(stderr, stateInitName, err)
	}
	return writeFloorLines(stdout, stderr, stateInitName, "bundle_id: "+oneLine(v.bundleID)+"\nfloor: no serial\n",
		"the floor file was made as asked")
}

// stateInitRoute gives routeID its route floor file holding no serial yet,
// and never replaces one.
func stateInitRoute(dir, routeID string, given map[string]bool, stdout, stderr io.Writer) int {
	switch {
	case given["bundle-id"]:
		return usageError(stderr, stateInitName, "--bundle-id names a plane's or a signer's floor, not a route's")
	case given["detector-id"]:
		return usageError(stderr, stateInitName, "--detector-id names a detector's floor, not a route's")
	case given["plane-id"] || given["tenant"] || given["project"]:
		return usageError(stderr, stateInitName, "--plane-id, --tenant and --project name a checkpoint floor, not a route's")
	case !given["route-id"]:
		return usageError(stderr, stateInitName, "--route-id is missing")
	}
	ctx, cancel := context.WithTimeout(context.Background(), floorLockWait)
	defer cancel()
	if err := policystate.InitRoute(ctx, dir, routeID); err != nil {
		return fail(stderr, stateInitName, err)
	}
	return writeFloorLines(stdout, stderr, stateInitName, "route_id: "+oneLine(routeID)+"\nfloor: no serial\n",
		"the floor file was made as asked")
}

// stateInitCheckpoint makes the checkpoint floor of a plane's checkpoints
// for its tenant and project, holding no checkpoint yet, and never replaces
// one. The plane only reads and raises it.
func stateInitCheckpoint(dir string, v *stateFlagValues, given map[string]bool, stdout, stderr io.Writer) int {
	switch {
	case given["bundle-id"] || given["route-id"] || given["detector-id"]:
		return usageError(stderr, stateInitName, "--bundle-id, --route-id and --detector-id name other floors, not a checkpoint floor")
	case !given["plane-id"] || !given["tenant"] || !given["project"]:
		return usageError(stderr, stateInitName, "--kind checkpoint takes --plane-id, --tenant and --project")
	}
	if err := gatewayconfig.CheckPlaneID(v.planeID); err != nil {
		return usageError(stderr, stateInitName, "--plane-id names no plane a configuration takes: "+err.Error())
	}
	scope := policystate.CheckpointScope{Plane: v.planeID, Tenant: v.tenant, Project: v.project}
	ctx, cancel := context.WithTimeout(context.Background(), floorLockWait)
	defer cancel()
	if err := policystate.InitCheckpoint(ctx, dir, scope); err != nil {
		return fail(stderr, stateInitName, err)
	}
	return writeFloorLines(stdout, stderr, stateInitName, "plane_id: "+oneLine(v.planeID)+"\ntenant: "+oneLine(v.tenant)+
		"\nproject: "+oneLine(v.project)+"\nfloor: no checkpoint\n", "the floor file was made as asked")
}

// stateInitDetector makes the floor of a detector outside the product for
// its tenant and project, holding no descriptor serial and no batch
// sequence yet, and never replaces one. findings import alone reads and
// raises it.
func stateInitDetector(dir string, v *stateFlagValues, given map[string]bool, stdout, stderr io.Writer) int {
	switch {
	case given["bundle-id"] || given["route-id"] || given["plane-id"]:
		return usageError(stderr, stateInitName, "--bundle-id, --route-id and --plane-id name other floors, not a detector's")
	case !given["detector-id"] || !given["tenant"] || !given["project"]:
		return usageError(stderr, stateInitName, "--kind detector takes --detector-id, --tenant and --project")
	case !detector.OutsideID(v.detectorID):
		return usageError(stderr, stateInitName, "--detector-id names no detector a descriptor may admit: 1 to 64 bytes of [a-z0-9._-], "+
			"starting with a letter or digit, and not "+detector.Builtin)
	}
	scope := policystate.DetectorScope{Detector: v.detectorID, Tenant: v.tenant, Project: v.project}
	ctx, cancel := context.WithTimeout(context.Background(), floorLockWait)
	defer cancel()
	if err := policystate.InitDetector(ctx, dir, scope); err != nil {
		return fail(stderr, stateInitName, err)
	}
	return writeFloorLines(stdout, stderr, stateInitName, "detector_id: "+oneLine(v.detectorID)+"\ntenant: "+oneLine(v.tenant)+
		"\nproject: "+oneLine(v.project)+"\nfloor: no descriptor serial, no batch sequence\n", "the floor file was made as asked")
}

// stateResetCommand sets a floor to the value named, lower or not, and prints
// the floor it replaced and the new one. Every flag but the new floor's is
// required, and the new floor is named in full or as --empty, never in part.
func stateResetCommand(args []string, stdout, stderr io.Writer) int {
	flags, v := stateResetFlags(stateResetName, stderr)
	given, status := parseStateFlags(flags, stateResetName, args, stderr, "kind")
	if status != exitOK {
		return status
	}
	if policystate.Kind(v.kind) == policystate.KindDetector {
		return stateResetDetector(flags.Arg(0), v, given, stdout, stderr)
	}
	for _, name := range []string{"bundle-id", "reason"} {
		if !given[name] {
			return usageError(stderr, stateResetName, "--"+name+" is missing")
		}
	}
	if given["detector-id"] || given["tenant"] || given["project"] || given["sequence"] {
		return usageError(stderr, stateResetName, "--detector-id, --tenant, --project and --sequence name a detector's floor, with --kind detector")
	}
	if !namesOneFloor(given, v.empty) {
		return usageError(stderr, stateResetName, "takes --empty, or --serial, --digest and --issued-at, and not both")
	}
	to, err := v.floor()
	if err != nil {
		return fail(stderr, stateResetName, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), floorLockWait)
	defer cancel()
	from, err := policystate.Reset(ctx, flags.Arg(0), policystate.Kind(v.kind), to, v.reason)
	if err != nil {
		return fail(stderr, stateResetName, err)
	}
	lines := "bundle_id: " + oneLine(v.bundleID) + "\nfrom: " + floorText(from) + "\nto: " + floorText(to) + "\n"
	return writeFloorLines(stdout, stderr, stateResetName, lines, "the floor was reset as asked")
}

// stateResetDetector sets the floor of a detector outside the product for
// its tenant and project to the value named, lower or not, records why, and
// prints the floor it replaced and the new one.
func stateResetDetector(dir string, v *stateFlagValues, given map[string]bool, stdout, stderr io.Writer) int {
	if message := detectorResetUsage(given, v.empty); message != "" {
		return usageError(stderr, stateResetName, message)
	}
	to := policystate.DetectorFloor{DetectorScope: policystate.DetectorScope{Detector: v.detectorID, Tenant: v.tenant, Project: v.project}}
	if !v.empty {
		to.Serial, to.Digest, to.Sequence = v.serial, v.digest, v.sequence
	}
	ctx, cancel := context.WithTimeout(context.Background(), floorLockWait)
	defer cancel()
	from, err := policystate.ResetDetector(ctx, dir, to, v.reason)
	if err != nil {
		return fail(stderr, stateResetName, err)
	}
	lines := "detector_id: " + oneLine(v.detectorID) + "\ntenant: " + oneLine(v.tenant) + "\nproject: " + oneLine(v.project) +
		"\nfrom: " + detectorFloorText(from) + "\nto: " + detectorFloorText(to) + "\n"
	return writeFloorLines(stdout, stderr, stateResetName, lines, "the floor was reset as asked")
}

// detectorResetUsage is what refuses the flags given to a detector floor's
// reset, or "" when they name a reason, the floor's scope and its new value
// whole, or as --empty, and no other kind's flag.
func detectorResetUsage(given map[string]bool, empty bool) string {
	switch {
	case !given["reason"]:
		return "--reason is missing"
	case given["bundle-id"] || given["issued-at"]:
		return "--bundle-id and --issued-at name a plane's or a signer's floor, not a detector's"
	case !given["detector-id"] || !given["tenant"] || !given["project"]:
		return "--kind detector takes --detector-id, --tenant and --project"
	case !namesOneDetectorFloor(given, empty):
		return "--kind detector takes --empty, or --serial, --digest and --sequence, and not both"
	}
	return ""
}

// namesOneDetectorFloor reports whether the flags given name a detector
// floor's new value once: --empty alone, or --serial, --digest and
// --sequence together.
func namesOneDetectorFloor(given map[string]bool, empty bool) bool {
	valued := given["serial"] || given["digest"] || given["sequence"]
	if given["empty"] {
		return empty && !valued
	}
	return given["serial"] && given["digest"] && given["sequence"]
}

// detectorFloorText spells a detector floor's values on one line.
func detectorFloorText(f policystate.DetectorFloor) string {
	seq := "batch sequence " + strconv.FormatInt(f.Sequence, 10)
	if f.Serial == 0 {
		return "no descriptor serial, " + seq
	}
	return "serial " + strconv.FormatInt(f.Serial, 10) + " digest " + f.Digest + ", " + seq
}

// namesOneFloor reports whether the flags given name the new floor once:
// --empty alone, or --serial, --digest and --issued-at together.
func namesOneFloor(given map[string]bool, empty bool) bool {
	valued := given["serial"] || given["digest"] || given["issued-at"]
	whole := given["serial"] && given["digest"] && given["issued-at"]
	if given["empty"] {
		return empty && !valued
	}
	return whole
}

// floor is the floor reset sets: none at all with --empty, else the one the
// three values name, its latest issuedAt its issuedAt.
func (v stateFlagValues) floor() (policy.Floor, error) {
	if v.empty {
		return policy.EmptyFloor(v.bundleID)
	}
	at, err := policy.ParseIssuedAt(v.issuedAt)
	if err != nil {
		return policy.Floor{}, fmt.Errorf("--issued-at: %w", err)
	}
	return policy.NewFloor(v.bundleID, v.serial, v.digest, at, at)
}

// writeFloorLines writes a state command's result. A write that fails is a
// failure that says the change was made all the same.
func writeFloorLines(stdout, stderr io.Writer, command, lines, done string) int {
	if _, err := io.WriteString(stdout, lines); err != nil {
		return fail(stderr, command, fmt.Errorf("writing to standard output: %w; %s", err, done))
	}
	return exitOK
}
