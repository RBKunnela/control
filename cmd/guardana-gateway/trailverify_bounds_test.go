package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/evidence/checkpoint"
)

func TestTrailVerifyReadsWithinTheDefaultBounds(t *testing.T) {
	want := trailVerifyBounds{file: 256 << 20, total: 1 << 30, limits: checkpoint.Limits{Exports: 10_000, Events: 1_000_000,
		Requests: 100_000, Checkpoints: 100_000, Seals: 1_000_000, Planes: 64}}
	if trailVerifyDefaults != want {
		t.Errorf("trail verify reads within %+v, want %+v", trailVerifyDefaults, want)
	}
}

func fileSize(t *testing.T, path string) int64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Size()
}

// TestTrailVerifyHoldsEachBoundAndRefusesOneMore: the paged case read
// within bounds set to exactly what it holds, then each bound one short.
func TestTrailVerifyHoldsEachBoundAndRefusesOneMore(t *testing.T) {
	dir := filepath.Join(trailVerifyDir, "paged")
	x1, x2, cps := filepath.Join(dir, "export-1.jsonl"), filepath.Join(dir, "export-2.jsonl"), filepath.Join(dir, "checkpoints.jsonl")
	a := &trailVerifyArgs{exports: valueList{x1, x2}, checkpoints: valueList{cps},
		planes: valueList{"plane-a=" + filepath.Join(trailVerifyDir, "keys", "plane-a.pub")}, tenant: tvTenant, project: tvProject}
	largest := max(fileSize(t, x1), fileSize(t, x2), fileSize(t, cps))
	exact := trailVerifyBounds{file: largest, total: fileSize(t, x1) + fileSize(t, x2) + fileSize(t, cps),
		limits: checkpoint.Limits{Exports: 2, Events: 7, Checkpoints: 2, Planes: 1}}
	in, err := trailVerifyInput(a, exact)
	if err != nil {
		t.Fatalf("at every bound: %v", err)
	}
	if in.Limits != exact.limits || len(in.Exports) != 2 || len(in.Checkpoints) != 2 {
		t.Errorf("read %d exports and %d checkpoints under %+v", len(in.Exports), len(in.Checkpoints), in.Limits)
	}
	for name, short := range map[string]func(*trailVerifyBounds){
		"file":        func(b *trailVerifyBounds) { b.file-- },
		"total":       func(b *trailVerifyBounds) { b.total-- },
		"exports":     func(b *trailVerifyBounds) { b.limits.Exports-- },
		"events":      func(b *trailVerifyBounds) { b.limits.Events-- },
		"checkpoints": func(b *trailVerifyBounds) { b.limits.Checkpoints-- },
		"planes":      func(b *trailVerifyBounds) { b.limits.Planes-- },
	} {
		b := exact
		short(&b)
		if _, err := trailVerifyInput(a, b); err == nil {
			t.Errorf("%s one short: read, want refused", name)
		} else if name == "exports" || name == "planes" {
			if !errors.Is(err, checkpoint.ErrBound) {
				t.Errorf("%s one short: %v, want ErrBound", name, err)
			}
		}
	}
}
