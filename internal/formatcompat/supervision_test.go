package formatcompat

import (
	"bytes"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/incident"
	"github.com/guardana/control/internal/notify"
	"github.com/guardana/control/internal/reviewlog/review"
	"github.com/guardana/control/internal/supervise"
)

func supervisionFormats() map[string]format {
	return map[string]format{
		"Procedure": {
			read:   bytesOf(func(b []byte) error { _, err := supervise.ReadProcedure(b); return err }),
			member: "schema_version",
		},
		"Procedure test cases": {readIn: "cmd/" + brand.CLI + "/formats_test.go"},
		"Rule pack":            {writeOnly: "supervise writes the pack it was built with and nothing in the tree reads it back"},
		"Detector descriptor": {
			read:     bytesOf(func(b []byte) error { _, err := detector.ReadDescriptor(b); return err }),
			nameless: map[string]string{"kind": "the reader answers every descriptor it refuses with \"detector: malformed\" alone"},
		},
		"Finding review": {
			read: bytesOf(func(b []byte) error {
				l, err := review.ParseLine(bytes.TrimSuffix(b, []byte("\n")))
				if err != nil {
					return err
				}
				_, err = review.ParseBody(l.Body)
				return err
			}),
			nameless: map[string]string{"kind": "the reader answers every review it refuses with review.ErrMalformed alone"},
		},
		"Incident package": {
			read:  bytesOf(func(b []byte) error { _, err := incident.Read(b); return err }),
			names: map[string]error{"kind": incident.ErrVersion},
		},
		"Incident preset": {read: bytesOf(func(b []byte) error { _, err := incident.ReadPreset(b); return err })},
		"Findings export": {writeOnly: "findings export writes it and nothing in the tree reads it back"},
		"Notifier": {
			read:   bytesOf(func(b []byte) error { _, err := notify.ReadNotice(bytes.TrimSuffix(b, []byte("\n"))); return err }),
			member: "kind",
		},
		"`notify` state directory": {readIn: "internal/notify/formats_test.go"},
		"Policy comparison report": {writeOnly: "policy compare writes it and nothing in the tree reads it back"},
		"Finding records and log":  {gap: "no record of 0.2, 0.3 or 0.4 stands in the tree to read, and the writer builds one only from a whole supervised run", gapRead: "`0.1`, `0.2`, `0.3`, `0.4`"},
		"Detector batch":           {gap: "a batch is read only under an admission its signed descriptor grants, which has no fixture yet", gapRead: "`detector-batch/v1alpha1`"},
	}
}
