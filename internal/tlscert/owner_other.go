//go:build !unix

package tlscert

import "os"

// The helper only runs on Unix systems; these stubs keep the package
// buildable for development on other systems.

func runningAsRoot() bool                   { return false }
func fileOwner(os.FileInfo) (int, bool)     { return 0, false }
func fileGroup(os.FileInfo) (int, bool)     { return -1, false }
func lookupUID(string) (int, bool)          { return 0, false }
func lookupGID(string) (int, bool)          { return 0, false }
func chown(path string, uid, gid int) error { return nil }
