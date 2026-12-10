package coverage

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

const (
	// ErrLines is JSON lines of a map this package does not read.
	ErrLines Error = "coverage: map lines refused"
	// ErrLinesVersion is a line of a kind other than LinesKind: another
	// format, or another version of this one, which is refused, never read
	// as this one.
	ErrLinesVersion Error = "coverage: map lines of a kind or version this build does not read"
)

const (
	// MaxLines bounds the lines ReadJSONLines reads, the summary among them.
	MaxLines = 100_000
	// maxLineBytes bounds one line before its newline.
	maxLineBytes = 1 << 20
)

var rowNames = []string{RowPath, RowUndeclaredEgress, RowUndeclaredEgressCut, RowUndeclaredProcess, RowUndeclaredProcessCut,
	RowRefused, RowUnseen, RowUnclosed, RowNotWhole, RowRunEgress, RowRunEgressCut, RowEgressJoin, RowUndeclaredPaths}

// ReadJSONLines reads what JSONLines wrote: every line one object of
// LinesKind, read strictly, a row this package names, then the summary,
// whose count of rows and of gaps the rows have to match, and nothing after
// it. A line of another kind or version is ErrLinesVersion; every other
// refusal, an input cut before its summary among them, is ErrLines.
func ReadJSONLines(r io.Reader) ([]Line, error) {
	in := bufio.NewReaderSize(struct{ io.Reader }{r}, maxLineBytes+1)
	var rows []Line
	for number := 1; ; number++ {
		raw, err := in.ReadSlice('\n')
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			return nil, fmt.Errorf("%w: line %d is over %d bytes", ErrLines, number, maxLineBytes)
		case errors.Is(err, io.EOF) && len(raw) == 0:
			return nil, fmt.Errorf("%w: no summary line: the lines were cut short", ErrLines)
		case errors.Is(err, io.EOF):
			return nil, fmt.Errorf("%w: line %d has no newline", ErrLines, number)
		case err != nil:
			return nil, err
		case number > MaxLines:
			return nil, fmt.Errorf("%w: more than %d lines", ErrLines, MaxLines)
		}
		l, err := readLine(raw[:len(raw)-1])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", number, err)
		}
		if l.Row != RowSummary {
			rows = append(rows, l)
			continue
		}
		if err := summaryHolds(l, rows); err != nil {
			return nil, fmt.Errorf("line %d: %w", number, err)
		}
		if _, err := in.ReadByte(); !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%w: a line after the summary", ErrLines)
		}
		return rows, nil
	}
}

func readLine(raw []byte) (Line, error) {
	if err := strictJSON(raw); err != nil {
		return Line{}, fmt.Errorf("%w: %w", ErrLines, err)
	}
	var probe struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return Line{}, fmt.Errorf("%w: not one object", ErrLines)
	}
	if probe.Kind != LinesKind {
		return Line{}, fmt.Errorf("%w: kind %s, want %s", ErrLinesVersion, strconv.QuoteToASCII(clip(probe.Kind)), LinesKind)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var l Line
	if err := dec.Decode(&l); err != nil {
		return Line{}, fmt.Errorf("%w: %s", ErrLines, strings.SplitN(err.Error(), "\n", 2)[0])
	}
	if l.Row != RowSummary && !slices.Contains(rowNames, l.Row) {
		return Line{}, fmt.Errorf("%w: row %s is not one this build reads", ErrLines, strconv.QuoteToASCII(clip(l.Row)))
	}
	if needsItem(l.Row) && l.Item == "" {
		return Line{}, fmt.Errorf("%w: a %s row names no item", ErrLines, l.Row)
	}
	return l, nil
}

// needsItem reports whether a row of row names the item it is of.
func needsItem(row string) bool {
	switch row {
	case RowUndeclaredEgressCut, RowUndeclaredProcessCut, RowRunEgressCut, RowUndeclaredPaths, RowSummary:
		return false
	}
	return true
}

// summaryHolds refuses a summary whose counts are not those of rows.
func summaryHolds(s Line, rows []Line) error {
	gaps := 0
	for _, l := range rows {
		if l.Gap {
			gaps++
		}
	}
	if s.Rows == nil || s.Gaps == nil || s.ExitStatus == nil || *s.Rows != len(rows) || *s.Gaps != gaps {
		return fmt.Errorf("%w: the summary does not count the %d row(s) and %d gap(s) before it", ErrLines, len(rows), gaps)
	}
	return nil
}
