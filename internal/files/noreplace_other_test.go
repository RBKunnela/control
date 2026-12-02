//go:build !linux && !darwin

package files

import (
	"errors"
	"runtime"
	"testing"
)

// TestNoReplaceIsRefusedNamingThePlatform: a platform with no rename that
// refuses a taken name answers ErrNoRenameNoReplace naming itself, as every
// other refusal of it names its cause.
func TestNoReplaceIsRefusedNamingThePlatform(t *testing.T) {
	err := renameNoReplace(nil, "from", "to")
	if !errors.Is(err, ErrNoRenameNoReplace) || err.Error() != string(ErrNoRenameNoReplace)+": "+runtime.GOOS {
		t.Errorf("a rename on %s: %v, want ErrNoRenameNoReplace naming the platform", runtime.GOOS, err)
	}
}
