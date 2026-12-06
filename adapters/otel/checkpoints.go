package otel

import (
	"context"
	"encoding/json"
	"log/slog"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/guardana/control/internal/brand"
)

// RecordTypeKey is the attribute that marks a log record of another type
// than an evidence line, and CheckpointRecordType its value on a record
// whose body is one checkpoint envelope line. An evidence record carries no
// such attribute, and a request holds records of one type only.
const (
	RecordTypeKey        = brand.OTelNamespace + ".record_type"
	CheckpointRecordType = "checkpoint"
)

// CheckpointPoll is how long the checkpoint exporter waits for a wake before
// it reads the log again.
const CheckpointPoll = 30 * time.Second

// CheckpointPage is a run of checkpoint lines and the position after the
// last of them.
type CheckpointPage struct {
	Lines [][]byte
	Next  uint64
}

// CheckpointSource reads at most limit checkpoint lines after position
// after from the plane's checkpoint log.
type CheckpointSource func(after uint64, limit int) (CheckpointPage, error)

// CheckpointCursor keeps the exporter's position across starts: Load once
// as it starts, Store after each run of checkpoints it is done with.
type CheckpointCursor interface {
	Load() (uint64, error)
	Store(at uint64) error
}

// CheckpointHooks are told what became of the checkpoints sent: Accepted
// after a request a collector accepted, Quarantined after n were passed
// over, refused or dropped. Either may be nil.
type CheckpointHooks struct {
	Accepted    func()
	Quarantined func(n int)
	// Stalled is told true once the export has failed StalledAfter times
	// running, and false at the next accepted send or read with nothing
	// left to send.
	Stalled func(stalled bool)
}

// StalledAfter is how many reads of the checkpoint log, or sends a collector
// did not take, fail running before the export is stalled. A collector that
// refuses a checkpoint outright quarantines it instead.
const StalledAfter = 3

// CheckpointStats counts what the checkpoint exporter did.
type CheckpointStats struct {
	Accepted, Quarantined, Refused uint64
}

// CheckpointExporter sends the plane's checkpoint log to the collector the
// exporter it was made from sends to, as records of their own type, in
// requests of their own, from a position of its own that its cursor keeps
// across starts.
type CheckpointExporter struct {
	e      *Exporter
	source CheckpointSource
	store  CheckpointCursor
	hooks  CheckpointHooks
	wake   chan struct{}
	cursor uint64
	// failures counts the reads and sends that failed running, and stalled
	// is what the Stalled hook was last told.
	failures int
	stalled  bool

	accepted, quarantined, refused atomic.Uint64
}

// Checkpoints returns the checkpoint exporter of e's collector over source,
// its position kept by cursor; a nil cursor keeps it in memory from the
// log's first line.
func (e *Exporter) Checkpoints(source CheckpointSource, cursor CheckpointCursor, hooks CheckpointHooks) *CheckpointExporter {
	return &CheckpointExporter{e: e, source: source, store: cursor, hooks: hooks, wake: make(chan struct{}, 1)}
}

// Wake tells the exporter a checkpoint was kept, without waiting.
func (c *CheckpointExporter) Wake() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// Stats reports the counters as they stand.
func (c *CheckpointExporter) Stats() CheckpointStats {
	return CheckpointStats{Accepted: c.accepted.Load(), Quarantined: c.quarantined.Load(), Refused: c.refused.Load()}
}

// Run sends every checkpoint the log holds after the position its cursor
// loads and then each one kept, until ctx ends; it returns nil then.
func (c *CheckpointExporter) Run(ctx context.Context) error {
	c.load()
	for {
		page, err := c.source(c.cursor, c.e.opts.MaxBatch)
		switch {
		case err != nil:
			c.readFailed(err)
		case len(page.Lines) > 0:
			if !c.deliver(ctx, page.Lines) {
				return nil
			}
			c.advance(page.Next)
			continue
		default:
			c.advance(page.Next)
			c.flowing()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-c.wake:
		case <-time.After(CheckpointPoll):
		}
	}
}

// load starts the position where the cursor keeps it, at the log's first
// line when it cannot say: what a collector holds already it skips.
func (c *CheckpointExporter) load() {
	if c.store == nil {
		return
	}
	at, err := c.store.Load()
	if err != nil {
		c.e.log.Warn("otel: the checkpoint cursor could not be read; sending the checkpoint log from its start", "error", err.Error())
		at = 0
	}
	c.cursor = at
}

// advance moves the position to next and stores it when it moved. A store
// that fails costs checkpoints sent again after a restart.
func (c *CheckpointExporter) advance(next uint64) {
	if next == c.cursor {
		return
	}
	c.cursor = next
	if c.store == nil {
		return
	}
	if err := c.store.Store(next); err != nil {
		c.e.log.Warn("otel: the checkpoint cursor was not kept; a restart sends these checkpoints again", "error", err.Error())
	}
}

// deliver sends lines until a collector accepts them or they are
// quarantined, halving a request the collector refuses as a whole. It
// reports false when ctx ended first.
func (c *CheckpointExporter) deliver(ctx context.Context, lines [][]byte) bool {
	body, err := encodeCheckpoints(lines)
	if err != nil {
		c.quarantine(len(lines), "the encoder refused the checkpoints")
		return true
	}
	delay, refusals := c.e.opts.Backoff, 0
	for {
		a := c.e.post(ctx, body, len(lines))
		if ctx.Err() != nil {
			return false
		}
		if a.class == classRefused && len(lines) > 1 {
			c.refused.Add(1)
			half := len(lines) / 2
			return c.deliver(ctx, lines[:half]) && c.deliver(ctx, lines[half:])
		}
		if c.settled(a, len(lines), &refusals) {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(delay):
		}
		delay = min(2*delay, c.e.opts.MaxBackoff)
	}
}

// settled reads one answer to a request of n checkpoints: accepted, or
// quarantined once the collector dropped some or refused the one
// maxRefusals times running. Anything else sends the request again.
func (c *CheckpointExporter) settled(a answer, n int, refusals *int) bool {
	switch {
	case a.class == classAccepted && a.rejected > 0:
		c.quarantine(n, "the collector dropped checkpoints from an accepted request")
		return true
	case a.class == classAccepted:
		c.accepted.Add(uint64(n)) //nolint:gosec // G115: a count of lines is never negative
		c.flowing()
		if c.hooks.Accepted != nil {
			c.hooks.Accepted()
		}
		return true
	case a.class == classRefused:
		c.refused.Add(1)
		if *refusals++; *refusals >= maxRefusals {
			c.quarantine(1, "the collector refused the checkpoint "+strconv.Itoa(*refusals)+" times running")
			return true
		}
		return false
	}
	*refusals = 0
	c.e.log.Warn("otel: checkpoints not accepted; sending them again",
		append(a.fields(), "error", c.e.scrub(a.err), "checkpoints", n)...)
	c.failed()
	return false
}

// readFailed logs a read of the checkpoint log that failed, at Warn for the
// first of a run of failures and at Debug after, and counts it.
func (c *CheckpointExporter) readFailed(err error) {
	level := slog.LevelDebug
	if c.failures == 0 {
		level = slog.LevelWarn
	}
	c.e.log.Log(context.Background(), level, "otel: the checkpoint log could not be read; reading it again later", "error", err.Error())
	c.failed()
}

// failed counts one read or send that failed, and stalls the export at
// StalledAfter running.
func (c *CheckpointExporter) failed() {
	if c.failures++; c.failures >= StalledAfter && !c.stalled {
		c.setStalled(true)
	}
}

// flowing ends a run of failures: a send was accepted, or a read found
// nothing left to send.
func (c *CheckpointExporter) flowing() {
	c.failures = 0
	if c.stalled {
		c.setStalled(false)
	}
}

func (c *CheckpointExporter) setStalled(stalled bool) {
	c.stalled = stalled
	if c.hooks.Stalled != nil {
		c.hooks.Stalled(stalled)
	}
}

// quarantine passes over n checkpoints the collector will not keep. They
// stay in the plane's checkpoint log.
func (c *CheckpointExporter) quarantine(n int, why string) {
	c.quarantined.Add(uint64(n)) //nolint:gosec // G115: a count of lines is never negative
	c.e.log.Error("otel: checkpoints quarantined; they stay in the plane's checkpoint log", "why", why, "checkpoints", n)
	if c.hooks.Quarantined != nil {
		c.hooks.Quarantined(n)
	}
}

// encodeCheckpoints builds one request over checkpoint lines: one log
// record per line, the line as its body, marked as a checkpoint.
func encodeCheckpoints(lines [][]byte) ([]byte, error) {
	records := make([]logRecord, 0, len(lines))
	for _, line := range lines {
		records = append(records, logRecord{SeverityNumber: severityInfo, SeverityText: severityInfoText,
			Body: anyValue{StringValue: string(line)}, Attributes: []keyValue{attribute(RecordTypeKey, CheckpointRecordType)}})
	}
	return json.Marshal(exportLogsServiceRequest{ResourceLogs: []resourceLogs{{
		Resource:  resource{Attributes: []keyValue{attribute("service.name", brand.Slug)}},
		ScopeLogs: []scopeLogs{{Scope: instrumentationScope{Name: brand.OTelNamespace}, LogRecords: records}},
	}}})
}
