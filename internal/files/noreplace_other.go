//go:build !linux && !darwin

package files

import "os"

func renameNoReplace(*os.File, string, string) error { return ErrNoRenameNoReplace }
