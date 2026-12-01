package trailfile

import (
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
)

// recordConfig is the record log of trail segments in dir as a reader opens
// it. A log of trail segments is of the segments kind: no key selects
// another until a second kind exists.
func recordConfig(dir string) recordlog.Config {
	return recordlog.Config{Kind: recordlog.KindSegments, Location: dir,
		Bounds: recordlog.Bounds{MaxLineBytes: evidence.MaxLineBytes}}
}

// openRecordLog opens the writer of cfg, handing visit each line it holds,
// with its live segment opened as Open opens a trail file.
func openRecordLog(cfg recordlog.Config, visit func([]byte) error) (recordlog.Log, error) {
	cfg.Visit = visit
	return segmentlog.Open(cfg, segmentlog.Options{OpenLive: openLive})
}

// InspectLog opens the log of trail segments in dir to read it as it is now,
// holding no lock and writing nothing. A log a log id names, an observation
// or a findings log, is no trail and is refused as recordlog.ErrLogKind.
func InspectLog(dir string) (recordlog.Reader, error) {
	return segmentlog.Inspect(recordConfig(dir))
}
