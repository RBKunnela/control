package listenerauth

import (
	"fmt"
	"os"
	"time"

	"github.com/guardana/control/internal/files"
)

// Load reads the token file at path once and returns the authenticator over
// its lines. The file must be a regular file this process's effective user
// owns, not a link, that neither its group nor others may read or write; any
// other is ErrFile. A file Parse refuses is refused as Parse says.
func Load(path string, clock func() time.Time) (*TokenFile, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFile, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: it is not a regular file (%s)", ErrFile, info.Mode().Type())
	}
	raw, err := files.ReadOwnedOf(path, MaxFileBytes, 0o077, os.Geteuid(), info)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFile, err)
	}
	lines, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	return New(lines, clock)
}
