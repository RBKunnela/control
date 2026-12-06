//go:build !unix

package segmentlog

import "io/fs"

// No writer opens here, because the platform keeps no permission bits; a
// reader judges each file by its descriptor.
const openFlags = 0

// singleName cannot count a file's names here, so no file has shown it has
// one.
func singleName(fs.FileInfo) bool { return false }
