package formatcompat

import (
	"bytes"

	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/coverage"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/segmentlog"
)

// fixtureLimit bounds what a reader that takes a count may read of a fixture.
const fixtureLimit = 1000

func trailFormats() map[string]format {
	return map[string]format{
		"Wire messages": {read: bytesOf(readEvents)},
		"Evidence export": {
			read:   bytesOf(func(b []byte) error { _, err := coverage.ReadExport(bytes.NewReader(b)); return err }),
			member: "version",
		},
		"Checkpoint export": {read: bytesOf(readCheckpointExport), member: "version"},
		"Checkpoint anchor": {
			read:   bytesOf(func(b []byte) error { _, err := checkpointfile.ReadAnchor(b); return err }),
			member: "version",
		},
		"Segment manifest": {read: func(dir string) error { return segmentlog.JudgeDir(dir, 1<<16) }},
		"Checkpoint envelope": {
			read: bytesOf(func(b []byte) error {
				_, err := checkpointfile.ParseEnvelope(bytes.TrimSuffix(b, []byte("\n")))
				return err
			}),
			nameless: map[string]string{"key": "the reader answers every envelope it refuses with checkpointfile.ErrEnvelope alone"},
		},
	}
}

// readEvents reads evidence lines as a trail's reader does: each line an
// event, and each event of a version this build reads.
func readEvents(b []byte) error {
	events, err := evidence.DecodeJSONL(bytes.NewReader(b), fixtureLimit)
	if err != nil {
		return err
	}
	for _, ev := range events {
		if err := evidence.CheckEventVersion(ev); err != nil {
			return err
		}
	}
	return nil
}

func readCheckpointExport(b []byte) error {
	_, _, _, err := checkpointfile.ReadExport(bytes.NewReader(b), fixtureLimit)
	return err
}
