//go:build openbsd

package sandbox

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Apply unveils exactly paths, locks the unveil list and pledges Promises.
// Programs started via exec (doas) are not restricted by these promises.
func Apply(paths []Path) error {
	for _, path := range paths {
		if err := unix.Unveil(path.Path, path.Permissions); err != nil {
			return fmt.Errorf("unveil %s: %w", path.Path, err)
		}
	}
	if err := unix.UnveilBlock(); err != nil {
		return fmt.Errorf("lock unveil: %w", err)
	}
	if err := unix.PledgePromises(Promises); err != nil {
		return fmt.Errorf("pledge: %w", err)
	}
	return nil
}

// Supported reports whether Apply restricts the process.
func Supported() bool { return true }
