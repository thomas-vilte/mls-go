//go:build !windows

package file

import (
	"fmt"
	"os"
)

// syncDir flushes dir, so that a file created, renamed or removed in it survives a crash.
func syncDir(dir string) error {
	f, err := os.Open(dir) //nolint:gosec // dir is constructed from the library's own base directory, not user input
	if err != nil {
		return fmt.Errorf("opening directory for sync: %w", err)
	}
	defer func() { _ = f.Close() }()
	if err := f.Sync(); err != nil {
		return fmt.Errorf("syncing directory: %w", err)
	}
	return nil
}
