//go:build unix

package approvals_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/approvals"
)

// TestAReaderAsksWhetherAPlaneRunsNow: the probe answers for the moment it
// is asked, not for when the reader opened, and a plane started again is
// seen again.
func TestAReaderAsksWhetherAPlaneRunsNow(t *testing.T) {
	p, dir, _ := heldOne(t)
	r := openReader(t, dir)
	for i, want := range []bool{true, false, true} {
		switch i {
		case 1:
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
		case 2:
			openPlaneAt(t, dir)
		}
		got, err := r.PlaneRunning(t.Context())
		if err != nil || got != want {
			t.Errorf("probe %d: PlaneRunning = %v, %v; want %v", i+1, got, err, want)
		}
	}
}

// TestAReaderDoesNotProbeADirectorySwappedUnderItsName: the opened
// directory, which its plane still holds, is renamed away and another store
// a plane holds stands at its name. Neither the old directory's lock nor the
// new one's answers for the name.
func TestAReaderDoesNotProbeADirectorySwappedUnderItsName(t *testing.T) {
	_, dir, _ := heldOne(t)
	r := openReader(t, dir)
	if err := os.Rename(dir, dir+".moved"); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	q, err := approvals.OpenPlane(other)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = q.Close() })
	if err := os.Rename(other, dir); err != nil {
		t.Fatal(err)
	}
	got, err := r.PlaneRunning(t.Context())
	if !errors.Is(err, approvals.ErrDirectoryChanged) || got {
		t.Errorf("PlaneRunning = %v, %v; want ErrDirectoryChanged", got, err)
	}
}

// TestAClosedReaderProbesNothing: a zero, a closed and a cancelled reader
// answer an error, never false alone.
func TestAClosedReaderProbesNothing(t *testing.T) {
	_, dir, _ := heldOne(t)
	var zero approvals.Reader
	if _, err := zero.PlaneRunning(t.Context()); !errors.Is(err, approvals.ErrClosed) {
		t.Errorf("a zero reader: %v, want ErrClosed", err)
	}
	r, err := approvals.OpenReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PlaneRunning(t.Context()); !errors.Is(err, approvals.ErrClosed) {
		t.Errorf("a closed reader: %v, want ErrClosed", err)
	}
	open := openReader(t, dir)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := open.PlaneRunning(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled probe: %v, want context.Canceled", err)
	}
}
