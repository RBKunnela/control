package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"

	"github.com/guardana/control/internal/coverage"
	ondisk "github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/incident"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/reaction"
	"github.com/guardana/control/internal/reaction/stoplist"
	"github.com/guardana/control/internal/reviewlog"
)

// maxCoverageLinesBytes bounds the coverage lines one export reads.
const maxCoverageLinesBytes = 64 << 20

// checkpointsUnread is why the checkpoints are missing from every package
// this binary writes: a checkpoint envelope's reader is part of the plane's
// evidence, which this binary never links.
const checkpointsUnread = "this command does not read checkpoint envelopes; their reader is part of the plane"

// readIncidentInput reads every input a names. A file or directory named
// that does not exist is an input stated missing; one that cannot be read
// refuses the export.
func readIncidentInput(a *incidentExportArgs) (incident.Input, error) {
	in := incident.Input{Tenant: a.tenant, Project: a.project,
		Scope:             incident.Scope{FindingID: a.finding, GroupID: a.group, RunID: a.run},
		CheckpointsUnread: checkpointsUnread}
	for _, dir := range a.findings {
		l, err := readIncidentFindings(dir)
		if err != nil {
			return in, err
		}
		in.Findings = append(in.Findings, l)
	}
	steps := []struct {
		named string
		read  func(*incident.Input) error
	}{
		{a.reviews, func(in *incident.Input) (err error) { in.Reviews, err = readIncidentReviews(a.reviews); return }},
		{a.evidence, func(in *incident.Input) (err error) { in.Trail, err = readIncidentTrail(a.evidence); return }},
		{a.coverage, func(in *incident.Input) (err error) { in.Coverage, err = readIncidentCoverage(a.coverage); return }},
		{a.stops, func(in *incident.Input) (err error) { in.Stops, err = readIncidentStops(a.stops); return }},
		{a.preset, func(in *incident.Input) (err error) { in.Preset, err = readIncidentPreset(a.preset); return }},
	}
	for _, s := range steps {
		if s.named == "" {
			continue
		}
		if err := s.read(&in); err != nil {
			return in, err
		}
	}
	return in, nil
}

// inputAbsent reports whether path does not exist. Only that states an input
// missing: once it exists, any error reading it, a file a log names gone
// among them, refuses the export.
func inputAbsent(flagName, path string) (bool, error) {
	_, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return true, nil
	case err != nil:
		return false, refusedInput(flagName, path, err)
	}
	return false, nil
}

func readIncidentFindings(dir string) (incident.FindingsLog, error) {
	l := incident.FindingsLog{Origin: incident.Origin{File: dir}}
	gone, err := inputAbsent("findings", dir)
	if err != nil || gone {
		l.Absent = gone
		return l, err
	}
	c, err := findinglog.ReadAnyDir(dir)
	if err != nil {
		return l, refusedInput("findings", logName(dir), err)
	}
	l.Detector = c.Kind == findinglog.KindDetectorFindings
	l.Records, l.Pruned, l.TailBytes, l.TailHeld = c.Records, c.Pruned, c.Tail.Bytes, c.Tail.Held
	return l, nil
}

func readIncidentReviews(dir string) (*incident.ReviewsLog, error) {
	l := &incident.ReviewsLog{Origin: incident.Origin{File: dir}}
	if gone, err := inputAbsent("reviews", dir); err != nil || gone {
		l.Absent = gone
		return l, err
	}
	c, err := reviewlog.Read(dir)
	if err != nil {
		return nil, refusedInput("reviews", logName(dir), err)
	}
	l.Tenant, l.Project, l.LogID, l.Lines, l.TailBytes = c.Tenant, c.Project, c.LogID, c.Lines, c.Tail
	return l, nil
}

func readIncidentTrail(path string) (*incident.Trail, error) {
	t := &incident.Trail{Origin: incident.Origin{File: path}}
	if gone, err := inputAbsent("evidence", path); err != nil || gone {
		t.Absent = gone
		return t, err
	}
	raw, err := readExportFile(path)
	if err != nil {
		return nil, err
	}
	x, events, err := coverage.ReadExportEvents(bytes.NewReader(raw))
	if err != nil {
		return nil, refusedInput("evidence", path, err)
	}
	t.Whole, t.NotWhole, t.Events = x.Whole, x.NotWhole, events
	return t, nil
}

func readIncidentCoverage(path string) (*incident.Coverage, error) {
	c := &incident.Coverage{Origin: incident.Origin{File: path}}
	if gone, err := inputAbsent("coverage", path); err != nil || gone {
		c.Absent = gone
		return c, err
	}
	raw, err := ondisk.ReadOwned(path, maxCoverageLinesBytes, descriptorForbidden, os.Geteuid())
	if err != nil {
		return nil, refusedInput("coverage", path, err)
	}
	rows, err := coverage.ReadJSONLines(bytes.NewReader(raw))
	if err != nil {
		return nil, refusedInput("coverage", path, err)
	}
	for _, r := range rows {
		c.Rows = append(c.Rows, incident.CoverageRow{Row: r.Row, Item: r.Item, State: r.State, Reason: r.Reason, Gap: r.Gap})
	}
	return c, nil
}

// readIncidentStops reads the stop list in dir line by line as it is,
// unjudged: a line ParseLine refuses, and a header after the first line, is
// named unread, a list that does not open with a header says so, and the
// bytes after the last newline are a tail.
func readIncidentStops(dir string) (*incident.StopList, error) {
	s := &incident.StopList{Origin: incident.Origin{File: dir}}
	if gone, err := inputAbsent("stops", dir); err != nil || gone {
		s.Absent = gone
		return s, err
	}
	raw, err := stoplist.Read(dir)
	if err != nil {
		return nil, refusedInput("stops", dir, err)
	}
	body := raw
	if i := bytes.LastIndexByte(raw, '\n'); i < len(raw)-1 {
		body, s.TailBytes = raw[:i+1], int64(len(raw)-i-1)
	}
	if len(body) == 0 {
		s.NoHeader = true
		return s, nil
	}
	readStopLines(s, body)
	return s, nil
}

// readStopLines takes into s each line of body, whole lines each ended by a
// newline, as readIncidentStops reads them.
func readStopLines(s *incident.StopList, body []byte) {
	for i, line := range bytes.Split(bytes.TrimSuffix(body, []byte("\n")), []byte("\n")) {
		n := int64(i + 1)
		l, err := reaction.ParseLine(line)
		switch {
		case err != nil || n > 1 && l.Kind == reaction.KindHeader:
			s.Unread = append(s.Unread, n)
			continue
		case n == 1 && l.Kind != reaction.KindHeader:
			s.NoHeader = true
		}
		if sl, ok := stopLine(n, l); ok {
			s.Lines = append(s.Lines, sl)
		}
	}
}

// stopLine is l as the package reads it, and false for a header.
func stopLine(n int64, l reaction.Line) (incident.StopLine, bool) {
	switch l.Kind {
	case reaction.KindStop:
		st := l.Stop
		return incident.StopLine{Line: n, Kind: incident.StopKindStop, TenantID: st.TenantID, ProjectID: st.ProjectID, EntryID: st.EntryID,
			FindingID: st.FindingID, RunID: st.RunID, Scope: st.Scope, Subject: st.Subject, ProcedureID: st.ProcedureID,
			ProcedureVersion: st.ProcedureVersion, ProcedureDigest: st.ProcedureDigest, RuleID: st.RuleID, RuleVersion: st.RuleVersion,
			CreatedAt: policy.FormatIssuedAt(st.CreatedAt), ExpiresAt: policy.FormatIssuedAt(st.ExpiresAt)}, true
	case reaction.KindCovered:
		c := l.Covered
		return incident.StopLine{Line: n, Kind: incident.StopKindCovered, TenantID: c.TenantID, ProjectID: c.ProjectID, FindingID: c.FindingID,
			RunID: c.RunID, Scope: c.Scope, Subject: c.Subject, CreatedAt: policy.FormatIssuedAt(c.CreatedAt)}, true
	case reaction.KindLift:
		lf := l.Lift
		return incident.StopLine{Line: n, Kind: incident.StopKindLift, RunID: lf.RunID, Scope: lf.Scope, Subject: lf.Subject,
			ThroughLine: lf.ThroughLine}, true
	}
	return incident.StopLine{}, false
}

func readIncidentPreset(path string) (*incident.Preset, error) {
	raw, err := ondisk.ReadOwned(path, incident.MaxPresetBytes, descriptorForbidden, os.Geteuid())
	if err != nil {
		return nil, refusedInput("preset", path, err)
	}
	p, err := incident.ReadPreset(raw)
	if err != nil {
		return nil, refusedInput("preset", path, err)
	}
	return p, nil
}
