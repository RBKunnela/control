//go:build !linux && !darwin

package files

import (
	"fmt"
	"os"
	"runtime"
)

func renameNoReplace(*os.File, string, string) error {
	return fmt.Errorf("%w: %s", ErrNoRenameNoReplace, runtime.GOOS)
}
