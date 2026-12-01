package lineexport

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/recordlog"
)

// liveOnly is a log of one live segment, the file name in dir, read as it
// stood; asking it whether a writer holds it runs grow first, as a writer
// that committed and let go between the read and the question.
type liveOnly struct {
	recordlog.Reader
	dir, name string
	live      recordlog.Segment
	grow      func()
}

type fileContent struct {
	*io.SectionReader
	f *os.File
}

func (c fileContent) Close() error { return c.f.Close() }

func (r liveOnly) Manifest() recordlog.Manifest {
	return recordlog.Manifest{LogID: "log-1", Live: r.live}
}

func (r liveOnly) First() recordlog.SegmentAnswer { return recordlog.Found(r.live) }

func (r liveOnly) Open(recordlog.Segment) (recordlog.Content, error) {
	f, err := os.Open(filepath.Join(r.dir, r.name))
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return fileContent{io.NewSectionReader(f, 0, info.Size()), f}, nil
}

func (r liveOnly) Holding() recordlog.Holding {
	r.grow()
	return recordlog.HoldingFree
}

// TestALiveTailThatGrewSinceTheReadIsHeld: bytes after the live segment's
// last newline, with no writer holding the log when asked but the file
// longer than the export read it, were a write in progress: the export
// reports them held, never as a gap; with the file as read they are a gap.
func TestALiveTailThatGrewSinceTheReadIsHeld(t *testing.T) {
	for _, grows := range []bool{false, true} {
		dir := t.TempDir()
		live := filepath.Join(dir, "live.jsonl")
		line := `"n a 1"` + "\n"
		if err := os.WriteFile(live, []byte(line+`"n b`), 0o600); err != nil {
			t.Fatal(err)
		}
		r := liveOnly{dir: dir, name: "live.jsonl", grow: func() {}, live: recordlog.Segment{Seq: 1, State: recordlog.StateLive,
			Lines: 1, Bytes: int64(len(line)), First: sha256.Sum256([]byte(line)), Last: sha256.Sum256([]byte(line)), File: "live.jsonl"}}
		if grows {
			r.grow = func() {
				f, err := os.OpenFile(live, os.O_WRONLY|os.O_APPEND, 0) //nolint:gosec // G304: the test's own temporary file
				if err == nil {
					_, err = f.WriteString(` 1"` + "\n")
					err = errors.Join(err, f.Close())
				}
				if err != nil {
					t.Error(err)
				}
			}
		}
		f := testFormat()
		f.PrunedBefore, f.Refusals.CursorExpired = true, errors.New("test: expired")
		var out bytes.Buffer
		tr, err := ExportLog(f, LogSource{Dir: dir, Open: func() (recordlog.Reader, error) { return r, nil }}, query(10), judge, &out)
		if err != nil {
			t.Fatal(err)
		}
		gap := strings.Contains(out.String(), `"reason":"partial_tail"`)
		if tr.WriterHeld != grows || gap == grows || tr.TailBytes != 4 {
			t.Errorf("grows %v: writer held %v, partial tail gap %v, tail %d; want held and no gap only when it grew\n%s",
				grows, tr.WriterHeld, gap, tr.TailBytes, out.String())
		}
	}
}
