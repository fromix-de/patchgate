//go:build !unix

package squidconf

// syncDir is a no-op on platforms that can not sync directories. These
// platforms are only used for development and tests.
func syncDir(string) error {
	return nil
}
