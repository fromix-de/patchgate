//go:build unix

package logtail

import (
	"io/fs"
	"syscall"
)

// fileID returns the inode number, which identifies a file across restarts.
func fileID(info fs.FileInfo) uint64 {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(stat.Ino)
	}
	return 0
}
