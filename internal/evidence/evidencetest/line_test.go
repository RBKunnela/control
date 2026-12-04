package evidencetest

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/evidence"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Every golden line comes back from LineOf byte for byte: the helper writes
// the plane's own spelling.
func TestLineOfWritesTheGoldenBytes(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "..", "..", "testdata", "evidence", "lines.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 0, 1<<16), 1<<20)
	n := 0
	for s.Scan() {
		golden, err := evidence.ParseLine(s.Bytes())
		if err != nil {
			t.Fatalf("golden line %d: %v", n+1, err)
		}
		if got := LineOf(t, golden.Event()).Bytes(); !bytes.Equal(got, s.Bytes()) {
			t.Errorf("golden line %d: LineOf wrote\n%s\nwant\n%s", n+1, got, s.Bytes())
		}
		n++
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no golden line read")
	}
	if got := LinesOf(t, []*controlv1.Event{nil, nil}); len(got) != 2 || got[0].Event() != nil || len(got[1].Bytes()) != 0 {
		t.Errorf("LinesOf of two nil events = %v, want two zero Lines", got)
	}
}

// failer records the first Fatalf instead of stopping the test.
type failer struct{ msg string }

func (*failer) Helper() {}
func (f *failer) Fatalf(format string, args ...any) {
	if f.msg == "" {
		f.msg = fmt.Sprintf(format, args...)
	}
}

// An event the codec cannot write stops the caller instead of yielding a line.
func TestLineOfStopsOnAnEventTheCodecRefuses(t *testing.T) {
	ev := &controlv1.Event{OccurredAt: &timestamppb.Timestamp{Seconds: 1 << 40}}
	var f failer
	_ = LineOf(&f, ev)
	if f.msg == "" {
		t.Fatal("LineOf of an event timed after the year 9999 did not call Fatalf")
	}
}
