package main

import (
	"context"
	"sync"
	"time"

	"github.com/guardana/control/adapters/otel"
	"github.com/guardana/control/internal/checkpointer"
	"github.com/guardana/control/internal/checkpointlog"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/metrics"
)

// checkpointTick is the most a due checkpoint waits past its interval.
const checkpointTick = time.Second

// sealingSink is the spool as the pipeline appends to it, noting each line
// it kept as where its chain stands, so a checkpoint can seal it. The note
// takes one short lock and waits on no signature and no write.
type sealingSink struct {
	evidence.Sink
	notary *checkpointer.Notary
}

func (s sealingSink) Append(ctx context.Context, line evidence.Line) error {
	if err := s.Sink.Append(ctx, line); err != nil {
		return err
	}
	s.notary.Note(checkpointer.Seal{RequestID: line.Event().GetRequestId(), ChainStart: line.ChainStart(),
		Count: line.Position(), Last: line.Digest()})
	return nil
}

// evidenceSink is what the pipeline appends its lines to: the spool, through
// the notary where the plane signs checkpoints.
func (p *plane) evidenceSink() evidence.Sink {
	if p.checkpoints == nil {
		return p.spool
	}
	return sealingSink{Sink: p.spool, notary: p.checkpoints.notary}
}

// attach makes the checkpoint exporter of e, which sends the plane's
// checkpoint log to e's collector from the position its cursor in dir keeps,
// and marks the integrity unknown while the collector refuses a checkpoint
// and has accepted none since.
func (c *planeCheckpoints) attach(e *otel.Exporter, dir string) {
	if c == nil || c.log == nil {
		return
	}
	cursor := checkpointlog.NewCursor(dir, c.log.Manifest().LogID)
	c.export = e.Checkpoints(func(after uint64, limit int) (otel.CheckpointPage, error) {
		return readCheckpoints(dir, after, limit)
	}, cursor, otel.CheckpointHooks{
		Accepted:    func() { c.state.Clear(checkpointer.CauseCollector) },
		Quarantined: func(int) { c.state.Set(checkpointer.CauseCollector) },
		Stalled:     c.exportStalled,
	})
}

// exportStalled marks the integrity unknown while the checkpoint export is
// stalled.
func (c *planeCheckpoints) exportStalled(stalled bool) {
	if stalled {
		c.state.Set(checkpointer.CauseStalled)
		return
	}
	c.state.Clear(checkpointer.CauseStalled)
}

// readCheckpoints reads the checkpoint log in dir after position after; a
// position past the log's end, which no cursor of this log stores, reads
// from its start.
func readCheckpoints(dir string, after uint64, limit int) (otel.CheckpointPage, error) {
	page, err := checkpointlog.ReadAfter(dir, after, limit)
	if err == nil && page.Total < after {
		page, err = checkpointlog.ReadAfter(dir, 0, limit)
	}
	return otel.CheckpointPage{Lines: page.Lines, Next: page.Next}, err
}

// start runs the signer until ctx ends and the checkpoint exporter until
// exportCtx does, each counted in wg.
func (c *planeCheckpoints) start(ctx, exportCtx context.Context, wg *sync.WaitGroup) {
	if c == nil {
		return
	}
	if c.signer != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tick := time.NewTicker(min(checkpointTick, c.interval))
			defer tick.Stop()
			c.signer.Run(ctx, tick.C, func(err error) {
				c.logger.Error("a checkpoint was not kept; the integrity of the trail is unknown until one is", "err", err)
			})
		}()
	}
	if c.export != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = c.export.Run(exportCtx)
		}()
	}
}

// stop signs the checkpoint of a clean stop, once the listeners are shut and
// the calls in flight closed or cut, so it seals every line they spooled.
func (c *planeCheckpoints) stop() {
	if c == nil || c.signer == nil {
		return
	}
	if err := c.signer.Stop(context.Background()); err != nil {
		c.logger.Error("the checkpoint of the stop was not kept; the integrity of the trail is unknown", "err", err)
	}
}

// close releases the checkpoint log.
func (c *planeCheckpoints) close() error {
	if c == nil || c.log == nil {
		return nil
	}
	return c.log.Close()
}

// health is the checkpoints member of the health answer: off where no key
// is configured, otherwise known or unknown with each cause, and what the
// signer and its exporter counted.
func (c *planeCheckpoints) health() map[string]any {
	state, causes := c.integrity()
	out := map[string]any{"integrity": state}
	if state == checkpointer.StateOff {
		return out
	}
	r := c.reading()
	named := make([]string, 0, len(causes))
	for _, cause := range causes {
		named = append(named, string(cause))
	}
	out["causes"], out["sequence"], out["kept"] = named, r.Signer.Sequence, r.Signer.Kept
	out["sign_failures"], out["append_failures"], out["floor_failures"] = r.Signer.SignFailures, r.Signer.AppendFailures, r.Signer.FloorFailures
	out["exported"], out["export_quarantined"], out["export_refused"] = r.Export.Accepted, r.Export.Quarantined, r.Export.Refused
	return out
}

// integrity is off, known or unknown, and the causes of an unknown one.
func (c *planeCheckpoints) integrity() (string, []checkpointer.Cause) {
	if c == nil {
		return checkpointer.StateOff, nil
	}
	return c.state.State()
}

// reading is what /metrics answers of the checkpoints.
func (c *planeCheckpoints) reading() metrics.CheckpointReading {
	if c == nil {
		return metrics.CheckpointReading{}
	}
	r := metrics.CheckpointReading{Unknown: map[checkpointer.Cause]uint64{}}
	for _, cause := range checkpointer.Causes() {
		r.Unknown[cause] = 0
	}
	state, causes := c.state.State()
	for _, cause := range causes {
		r.Unknown[cause] = 1
	}
	r.Signing = c.signer != nil && state == checkpointer.StateKnown
	if c.signer != nil {
		r.Signer = c.signer.Stats()
	}
	if c.export != nil {
		st := c.export.Stats()
		r.Export = metrics.CheckpointExport{Accepted: st.Accepted, Quarantined: st.Quarantined, Refused: st.Refused}
	}
	return r
}
