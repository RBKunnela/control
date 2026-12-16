package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/checkpointlog"
	"github.com/guardana/control/internal/evidence/checkpoint"
)

// trailAnchorForm is how trail anchor is called.
const trailAnchorForm = "anchor --plane <id>=<public-key-file>... <dir>"

// trailAnchorCommand takes --plane, one or more times, and one directory,
// and writes the anchor of its checkpoint log for the planes named.
func trailAnchorCommand(flags *flag.FlagSet, planes *valueList, args []string, stdout, stderr io.Writer) int {
	refuse := func(message string) int {
		writeLine(stderr, flags.Name()+" anchor: "+message+": "+flags.Name()+" "+trailAnchorForm)
		return exitUsage
	}
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	stray := ""
	flags.Visit(func(f *flag.Flag) {
		if stray == "" && f.Name != "plane" {
			stray = f.Name
		}
	})
	switch {
	case stray != "":
		return refuse("--" + stray + " is not one it takes; it takes --plane")
	case len(*planes) == 0 || len(*planes) > checkpointfile.MaxAnchorPlanes:
		return refuse(fmt.Sprintf("give --plane 1 to %d times", checkpointfile.MaxAnchorPlanes))
	case flags.NArg() != 1:
		return refuse("name one directory, the plane's evidence.dir or a collector's")
	}
	keys := map[string]checkpoint.Key{}
	for _, p := range *planes {
		if err := readTrailPlane(keys, p); err != nil {
			writeLine(stderr, brand.Gateway+": trail anchor: "+oneLine(err.Error()))
			return exitUsage
		}
	}
	return trailAnchor(flags.Arg(0), keys, stdout, stderr)
}

// trailAnchor writes the anchor of the checkpoint log beside the spool or
// the trail in dir for the planes keys names: for each, every envelope at
// the highest sequence at which one its key verifies, and the plane's prune
// mark. It counts on stderr, by plane, the envelopes it skipped as not
// verifying, and the envelopes of planes keys does not name. It exits 0
// once the anchor is written, and 2, writing nothing to stdout, when the log
// cannot be read whole within the anchor's bounds, a plane named has no
// envelope its key verifies, or the anchor could not be written.
func trailAnchor(dir string, keys map[string]checkpoint.Key, stdout, stderr io.Writer) int {
	say := func(message string) { writeLine(stderr, brand.Gateway+": trail anchor: "+oneLine(message)) }
	refuse := func(err error) int {
		say(err.Error())
		return exitUsage
	}
	newest, skipped, err := checkpointlog.ReadNewest(dir, checkpointlog.NewestBounds{Planes: checkpointfile.MaxAnchorPlanes,
		Lines: checkpointfile.MaxAnchorEnvelopes, Bytes: checkpointfile.MaxAnchorBytes}, keys)
	if err != nil {
		return refuse(fmt.Errorf("%s: %w", strconv.Quote(dir), err))
	}
	for _, id := range slices.Sorted(maps.Keys(skipped.Unverified)) {
		say(fmt.Sprintf("plane %s: envelopes its --plane key does not verify, skipped: %d", strconv.QuoteToASCII(id), skipped.Unverified[id]))
	}
	if skipped.Unnamed > 0 {
		say(fmt.Sprintf("envelopes of planes no --plane names, ignored: %d", skipped.Unnamed))
	}
	held := map[string]bool{}
	for _, n := range newest {
		held[n.Plane] = true
	}
	for _, id := range slices.Sorted(maps.Keys(keys)) {
		if !held[id] {
			return refuse(fmt.Errorf("%s: the log holds no envelope of plane %s its --plane key verifies, so there is nothing "+
				"to anchor", strconv.Quote(dir), strconv.QuoteToASCII(id)))
		}
	}
	planes := make([]checkpointfile.AnchorPlane, 0, len(newest))
	for _, n := range newest {
		planes = append(planes, checkpointfile.AnchorPlane{Plane: n.Plane, Tenant: n.Tenant, Project: n.Project, Sequence: n.Sequence,
			Envelopes: n.Lines, PrunedThrough: n.PrunedThrough, HasPruneMark: n.HasPruneMark})
	}
	var buf bytes.Buffer
	if err := checkpointfile.WriteAnchor(&buf, planes); err != nil {
		return refuse(err)
	}
	if _, err := stdout.Write(buf.Bytes()); err != nil {
		return refuse(errors.Join(errors.New("writing to standard output"), err))
	}
	return exitOK
}
