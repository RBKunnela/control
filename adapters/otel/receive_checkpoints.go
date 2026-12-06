package otel

import (
	"bytes"
	"context"
	"fmt"
	"unicode/utf8"

	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/evidence/checkpoint"
)

// CheckpointSink keeps the checkpoint lines a receiver accepted, each as the
// bytes received, and returns nil only once every one is durable. An error
// matching ErrSinkRefused refuses them for good.
type CheckpointSink interface {
	AppendCheckpoints(ctx context.Context, lines [][]byte) error
}

// ReceiverOption configures a receiver beyond its evidence sink.
type ReceiverOption func(*receiver)

// WithCheckpoints has the receiver hand the checkpoint records it reads to
// sink. A receiver without it refuses them with 400.
func WithCheckpoints(sink CheckpointSink) ReceiverOption {
	return func(h *receiver) { h.checkpoints = sink }
}

// Records are what one request carries: evidence lines, or checkpoint
// envelope lines, never both.
type Records struct {
	Evidence    []evidence.Line
	Checkpoints [][]byte
}

// ReadRecords reads a request as ReadRequest does, except that a request
// whose every record is marked with RecordTypeKey as CheckpointRecordType
// carries checkpoints: each body one DSSE envelope of the checkpoint payload
// type, within evidence.MaxLineBytes and with no line end, whose payload
// checkpoint.Decode reads. Its signature is not checked. A request mixing
// marked and unmarked records, and a record marked with another type, are
// refused.
func ReadRecords(body []byte) (Records, error) {
	if len(body) > MaxRequestBytes {
		return Records{}, fmt.Errorf("%w: %d bytes, limit %d", ErrRequestTooLarge, len(body), MaxRequestBytes)
	}
	if !utf8.Valid(body) {
		return Records{}, refuse("the request is not UTF-8")
	}
	r := &requestReader{}
	if err := r.request(body); err != nil {
		return Records{}, err
	}
	marked := 0
	for i, mark := range r.marks {
		switch mark {
		case "":
			continue
		case CheckpointRecordType:
			marked++
		default:
			return Records{}, refuse("log record %d names a record type this receiver does not read", i+1)
		}
	}
	switch marked {
	case 0:
		lines, err := r.evidenceLines()
		return Records{Evidence: lines}, err
	case len(r.marks):
		lines, err := r.checkpointLines()
		return Records{Checkpoints: lines}, err
	}
	return Records{}, refuse("the request mixes checkpoints with evidence lines")
}

// checkpointLines reads each body as one checkpoint envelope line.
func (r *requestReader) checkpointLines() ([][]byte, error) {
	lines := make([][]byte, 0, len(r.bodies))
	for i, body := range r.bodies {
		line := []byte(body)
		if bytes.ContainsAny(line, "\r\n") {
			return nil, fmt.Errorf("%w: log record %d holds a line end", ErrRequest, i+1)
		}
		env, err := checkpointfile.ParseEnvelope(line)
		if err != nil {
			return nil, fmt.Errorf("%w: log record %d: %w", ErrRequest, i+1, err)
		}
		if env.PayloadType != checkpoint.PayloadType {
			return nil, fmt.Errorf("%w: log record %d is an envelope of another payload type", ErrRequest, i+1)
		}
		if _, err := checkpoint.Decode(env.Payload); err != nil {
			return nil, fmt.Errorf("%w: log record %d: %w", ErrRequest, i+1, err)
		}
		lines = append(lines, line)
	}
	return lines, nil
}
