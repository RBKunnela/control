package obsrecords

import (
	"errors"
	"fmt"
	"strings"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/observe"
)

// ReadLabel names what the import's read count counts: lines.
const ReadLabel = "lines_read"

var (
	// ErrDescriptor reports a descriptor this importer cannot serve. The
	// message names the member.
	ErrDescriptor = errors.New("obsrecords: descriptor not served")
	// ErrReceived reports an arrival time no record can carry.
	ErrReceived = errors.New("obsrecords: received time refused")
)

// Check holds a descriptor to its kind. Kind observation-records owns no
// member, so there is nothing more of its own to judge; observe.CheckNeutral
// judges the rest, trust among it, and a caller runs both.
func Check(d *observev1.SourceDescriptor) error {
	if d == nil {
		return fmt.Errorf("%w: absent", ErrDescriptor)
	}
	if d.GetKind() != observe.KindObservationRecords {
		return fmt.Errorf("%w: kind: %q, want %q", ErrDescriptor, d.GetKind(), observe.KindObservationRecords)
	}
	return nil
}

// checkDescriptor is what Import serves: a descriptor through both halves of
// its checks and a digest in the one form a record carries.
func checkDescriptor(d *observev1.SourceDescriptor, sha string) error {
	if d == nil {
		return fmt.Errorf("%w: absent", ErrDescriptor)
	}
	if err := observe.CheckNeutral(d); err != nil {
		return fmt.Errorf("%w: %w", ErrDescriptor, err)
	}
	if err := Check(d); err != nil {
		return err
	}
	if len(sha) != 64 || strings.Trim(sha, "0123456789abcdef") != "" {
		return fmt.Errorf("%w: descriptor digest is not 64 lowercase hex digits", ErrDescriptor)
	}
	return nil
}
