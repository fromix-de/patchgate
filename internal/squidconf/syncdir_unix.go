//go:build unix

package squidconf

import (
	"errors"
	"os"
)

// syncDir flushes directory metadata so that renames survive a crash.
func syncDir(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(handle.Sync(), handle.Close())
}
