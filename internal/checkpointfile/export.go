package checkpointfile

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/evidence/checkpoint"
)

const (
	// ExportFormat names the checkpoint export.
	ExportFormat = brand.OTelNamespace + ".checkpoint-export"
	// ExportVersion is its version, read by the MAJOR.MINOR rules of the
	// wire contracts.
	ExportVersion = "0.1"
	exportMajor   = "0"

	// MaxExportLineBytes bounds one record of the checkpoint export before
	// its line end: an envelope line and the record around it.
	MaxExportLineBytes = evidence.MaxLineBytes + 4096
	// MaxLogBytes bounds the collector log the header names.
	MaxLogBytes = 4096
)

// ErrExport is a checkpoint export this package does not read. Its text
// names the line and the member at fault, never what they hold.
var ErrExport = errors.New("checkpointfile: not a checkpoint export")

const (
	typeHeader     = "header"
	typeCheckpoint = "checkpoint"
	typeTrailer    = "trailer"
)

// ExportHeader is what the checkpoint export's header says besides its
// format: the collector log it was read from, for information only, and how
// many checkpoints before the first exported are gone.
type ExportHeader struct {
	Log          string
	PrunedBefore uint64
	// After is the position the export was written after.
	After uint64
}

// ExportTrailer is what the checkpoint export's last line says: whether no
// checkpoint followed in the log when it was written, and the position the
// next export starts after.
type ExportTrailer struct {
	EndReached bool
	Next       uint64
}

type headerJSON struct {
	Type         string `json:"type"`
	Format       string `json:"format"`
	Version      string `json:"version"`
	Log          string `json:"log"`
	PrunedBefore uint64 `json:"pruned_before"`
	After        uint64 `json:"after"`
}

type trailerJSON struct {
	Type       string `json:"type"`
	EndReached bool   `json:"end_reached"`
	Next       uint64 `json:"next"`
}

// WriteExport writes the checkpoint export: the header, one record per
// envelope line, in the order given, then the trailer t. It refuses a line
// ParseEnvelope refuses, and a log name past MaxLogBytes.
func WriteExport(w io.Writer, h ExportHeader, envelopes [][]byte, t ExportTrailer) error {
	if len(h.Log) > MaxLogBytes {
		return fmt.Errorf("%w: the log's name is past %d bytes", ErrExport, MaxLogBytes)
	}
	var buf bytes.Buffer
	if err := encodeRecord(&buf, headerJSON{Type: typeHeader, Format: ExportFormat, Version: ExportVersion, Log: h.Log,
		PrunedBefore: h.PrunedBefore, After: h.After}); err != nil {
		return err
	}
	if _, err := w.Write(buf.Bytes()); err != nil {
		return err
	}
	for i, line := range envelopes {
		if _, err := ParseEnvelope(line); err != nil {
			return fmt.Errorf("envelope %d: %w", i+1, err)
		}
		buf.Reset()
		buf.WriteString(`{"type":"checkpoint","envelope":`)
		buf.Write(line)
		buf.WriteString("}\n")
		if _, err := w.Write(buf.Bytes()); err != nil {
			return err
		}
	}
	buf.Reset()
	if err := encodeRecord(&buf, trailerJSON{Type: typeTrailer, EndReached: t.EndReached, Next: t.Next}); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

func encodeRecord(buf *bytes.Buffer, v any) error {
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("%w: %w", ErrExport, err)
	}
	return nil
}

// ReadExport reads a checkpoint export of at most limit checkpoints: its
// header, of this format and major, checkpoint records whose envelopes
// ParseEnvelope reads, then its trailer. It refuses a line past
// MaxExportLineBytes, a blank line, a record of another type, a second
// header, an export its trailer does not end, and a last line cut short; the
// order and the content of the checkpoints are the verifier's to judge.
func ReadExport(r io.Reader, limit int) (ExportHeader, []checkpoint.Envelope, ExportTrailer, error) {
	in := bufio.NewReaderSize(struct{ io.Reader }{r}, MaxExportLineBytes+1)
	x := exportReader{limit: limit}
	for number := 1; ; number++ {
		raw, err := readLine(in)
		switch {
		case errors.Is(err, io.EOF) && number == 1:
			return ExportHeader{}, nil, ExportTrailer{}, fmt.Errorf("%w: no header", ErrExport)
		case errors.Is(err, io.EOF) && !x.ended:
			return ExportHeader{}, nil, ExportTrailer{}, fmt.Errorf("%w: cut short before its trailer", ErrExport)
		case errors.Is(err, io.EOF):
			return x.header, x.envelopes, x.trailer, nil
		case err != nil:
		case number == 1:
			x.header, err = readExportHeader(raw)
		default:
			err = x.record(raw)
		}
		if err != nil {
			return ExportHeader{}, nil, ExportTrailer{}, fmt.Errorf("%w: line %d: %w", ErrExport, number, err)
		}
	}
}

// exportReader is what ReadExport has read past the header.
type exportReader struct {
	limit     int
	header    ExportHeader
	envelopes []checkpoint.Envelope
	trailer   ExportTrailer
	ended     bool
}

// record reads one record after the header: a checkpoint, or the trailer,
// after which nothing may follow.
func (x *exportReader) record(raw []byte) error {
	m, err := object(raw, []string{"type", "envelope", "end_reached", "next"}, []string{"type"})
	if err != nil {
		return err
	}
	t, err := m.str("type")
	switch {
	case err != nil:
		return err
	case x.ended:
		return errors.New("a record after the trailer")
	case t == typeCheckpoint:
		if len(x.envelopes) >= x.limit {
			return fmt.Errorf("more than %d checkpoints", x.limit)
		}
		env, err := readCheckpointRecord(m)
		x.envelopes = append(x.envelopes, env)
		return err
	case t == typeTrailer:
		x.trailer, err = readTrailer(m)
		x.ended = err == nil
		return err
	}
	return errors.New("type: not a record type this reader knows")
}

// readLine is one line without its line end. A line past the bound, and a
// last line no line end closes, are refused.
func readLine(in *bufio.Reader) ([]byte, error) {
	raw, err := in.ReadSlice('\n')
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		return nil, fmt.Errorf("past %d bytes", MaxExportLineBytes)
	case err == io.EOF && len(raw) == 0:
		return nil, io.EOF
	case err == io.EOF:
		return nil, errors.New("cut short: no line end")
	case err != nil:
		return nil, fmt.Errorf("reading: %w", err)
	}
	return raw[:len(raw)-1], nil
}

func readExportHeader(raw []byte) (ExportHeader, error) {
	all := []string{"type", "format", "version", "log", "pruned_before", "after"}
	m, err := object(raw, all, all)
	if err != nil {
		return ExportHeader{}, err
	}
	if t, err := m.str("type"); err != nil || t != typeHeader {
		return ExportHeader{}, errors.New("the first record is not the header")
	}
	if f, err := m.str("format"); err != nil || f != ExportFormat {
		return ExportHeader{}, fmt.Errorf("format: not %s", ExportFormat)
	}
	if v, err := m.str("version"); err != nil || !ofMajor(v, exportMajor) {
		return ExportHeader{}, fmt.Errorf("version: not of major %s", exportMajor)
	}
	var h ExportHeader
	if h.Log, err = m.str("log"); err != nil || len(h.Log) > MaxLogBytes {
		return ExportHeader{}, fmt.Errorf("log: not a string of at most %d bytes", MaxLogBytes)
	}
	if h.PrunedBefore, err = m.count("pruned_before"); err != nil {
		return ExportHeader{}, err
	}
	if h.After, err = m.count("after"); err != nil {
		return ExportHeader{}, err
	}
	return h, nil
}

func readCheckpointRecord(m members) (checkpoint.Envelope, error) {
	if err := only(m, "type", "envelope"); err != nil {
		return checkpoint.Envelope{}, err
	}
	return ParseEnvelope(m["envelope"])
}

func readTrailer(m members) (ExportTrailer, error) {
	if err := only(m, "type", "end_reached", "next"); err != nil {
		return ExportTrailer{}, err
	}
	var t ExportTrailer
	var err error
	if t.EndReached, err = m.flag("end_reached"); err != nil {
		return ExportTrailer{}, err
	}
	if t.Next, err = m.count("next"); err != nil {
		return ExportTrailer{}, err
	}
	return t, nil
}

// only refuses m unless it holds every member named and no other.
func only(m members, names ...string) error {
	for _, name := range names {
		if _, ok := m[name]; !ok {
			return fmt.Errorf("%s: required", name)
		}
	}
	if len(m) != len(names) {
		return errors.New("a member this record does not have")
	}
	return nil
}

// ofMajor reports whether v is MAJOR.MINOR in decimal with this major.
func ofMajor(v, major string) bool {
	maj, minor, ok := strings.Cut(v, ".")
	return ok && maj == major && decimal(minor)
}

func decimal(s string) bool {
	if s == "" || (len(s) > 1 && s[0] == '0') || len(s) > 9 {
		return false
	}
	return strings.Trim(s, "0123456789") == ""
}
