package file

// syncDir does nothing on Windows. A directory opened with os.Open cannot be flushed there (FlushFileBuffers
// needs write access, which a directory handle from os.Open does not have), so syncing it would fail every
// write. The file system records the rename itself; the file's contents are still flushed before it.
func syncDir(string) error {
	return nil
}
