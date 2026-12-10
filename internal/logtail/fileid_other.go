//go:build !unix

package logtail

import "io/fs"

// fileID is unavailable on development platforms; zero means "unknown" and
// resuming then relies on the stored offset alone.
func fileID(fs.FileInfo) uint64 {
	return 0
}
