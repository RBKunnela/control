package metrics

import (
	"slices"
	"strconv"

	"github.com/guardana/control/internal/checkpointer"
)

// CheckpointReading is what the plane's checkpoint signer and exporter
// counted (ADR-0096); all zero where no checkpoint key is configured.
type CheckpointReading struct {
	// Signing says the signer signs: its key and floor were read, the key's
	// trust holds and no cause leaves the integrity unknown.
	Signing bool
	// Unknown holds, while a key is configured, 1 under each cause the
	// integrity of the checkpoints is unknown for and 0 under every other
	// one checkpointer.Causes names; nothing while no key is.
	Unknown map[checkpointer.Cause]uint64
	Signer  checkpointer.Stats
	Export  CheckpointExport
}

// CheckpointExport is what the checkpoint exporter counted.
type CheckpointExport struct {
	Accepted, Quarantined, Refused uint64
}

// checkpointCauses are the causes an unknown integrity names.
var checkpointCauses = checkpointer.Causes()

// checkpointRows are the checkpoint signer's and its exporter's.
var checkpointRows = []Metric{
	flag("checkpoint_signing", "Checkpoints.Signing",
		"1 when the plane signs checkpoints over its trail: its checkpoint key and floor were read, the key's trust "+
			"holds and no cause leaves the integrity unknown. 0 when no checkpoint key is configured.",
		func(r Reading) bool { return r.Checkpoints.Signing }),
	labelled(Gauge, "checkpoint_integrity_unknown", "cause", "Checkpoints.Unknown",
		"While a checkpoint key is configured, 1 under each cause the integrity of the plane's checkpoints is unknown "+
			"for and 0 under every other, so a known integrity reads 0 under every cause; no sample while no key is. "+
			"A cause outside the signer's list is counted under "+Other+".",
		func(r Reading) ([]sample, error) {
			return closedSamples(r.Checkpoints.Unknown, func(c checkpointer.Cause) bool { return slices.Contains(checkpointCauses, c) })
		}),
	count("checkpoints_kept_total", "Checkpoints.Signer.Kept",
		"Checkpoints signed and kept in the checkpoint log.",
		func(r Reading) uint64 { return r.Checkpoints.Signer.Kept }),
	count("checkpoint_sign_failures_total", "Checkpoints.Signer.SignFailures",
		"Checkpoints that could not be signed; their seals go into the next.",
		func(r Reading) uint64 { return r.Checkpoints.Signer.SignFailures }),
	count("checkpoint_append_failures_total", "Checkpoints.Signer.AppendFailures",
		"Signed checkpoints the checkpoint log did not keep; their seals go into the next.",
		func(r Reading) uint64 { return r.Checkpoints.Signer.AppendFailures }),
	count("checkpoint_floor_failures_total", "Checkpoints.Signer.FloorFailures",
		"Kept checkpoints the checkpoint floor could not be raised to.",
		func(r Reading) uint64 { return r.Checkpoints.Signer.FloorFailures }),
	{
		Name: Prefix() + "checkpoint_sequence", Type: Gauge, Reads: "Checkpoints.Signer.Sequence",
		Help: "Sequence of the last checkpoint kept, or of the floor the signer went on from.",
		read: func(r Reading) ([]sample, error) {
			return one(strconv.FormatUint(r.Checkpoints.Signer.Sequence, 10)), nil
		},
	},
	count("checkpoint_exporter_accepted_total", "Checkpoints.Export.Accepted",
		"Checkpoints a collector accepted.",
		func(r Reading) uint64 { return r.Checkpoints.Export.Accepted }),
	count("checkpoint_exporter_quarantined_total", "Checkpoints.Export.Quarantined",
		"Checkpoints the exporter passed over after a collector refused them three times running or dropped them; "+
			"they stay in the plane's checkpoint log.",
		func(r Reading) uint64 { return r.Checkpoints.Export.Quarantined }),
	count("checkpoint_exporter_refused_total", "Checkpoints.Export.Refused",
		"Answers 400, 413 and 422 to requests of checkpoints.",
		func(r Reading) uint64 { return r.Checkpoints.Export.Refused }),
}
