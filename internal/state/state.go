// Package state keeps a role's files so that a crash or a full disk cannot
// damage them (SPEC §7): every file is replaced by writing a new one beside
// it and renaming it into place, and a state directory and its files belong
// to their own account alone.
package state

import "errors"

// Dir is one state directory. Its methods are safe for use by several
// goroutines; two writes of the same name are applied one after the other.
type Dir struct {
	path string
}

// ErrName is returned for a file name that is not a single plain element.
var ErrName = errors.New("state: file name must be one element of letters, digits, '.', '_' and '-', not starting with '.'")

// ErrTooLarge is returned by Read for a file larger than the caller allows.
var ErrTooLarge = errors.New("state: file larger than the limit given")

// ErrExposed is returned by Open for a directory that other accounts can
// read or write, or that is not a real directory.
var ErrExposed = errors.New("state: directory is not private to its account")

// Open returns the state directory at path. If nothing is there it is made,
// with mode 0700, as are missing parents. Open refuses, with ErrExposed, a
// path that is a symbolic link, is not a directory, or has any permission
// bit set for group or others. It removes temporary files that an
// interrupted write left behind.
func Open(path string) (*Dir, error) {
	panic("not implemented")
}

// Path returns the directory's absolute path.
func (d *Dir) Path() string {
	panic("not implemented")
}

// Sub opens the directory name inside d, under the rules of Open. Keys are
// kept apart from state that changes by giving each a Sub of its own.
func (d *Dir) Sub(name string) (*Dir, error) {
	panic("not implemented")
}

// Write replaces the file name with data. The new contents are written to a
// temporary file in the same directory with mode 0600 and flushed to disk,
// the temporary file is renamed over name, and the directory is flushed. If
// any step fails, the old file is untouched, the temporary file is removed
// and the error is returned: a full disk never leaves a short or empty file
// under name.
func (d *Dir) Write(name string, data []byte) error {
	panic("not implemented")
}

// WriteOnce creates the file name with data, in the same careful way as
// Write, and fails with an error wrapping fs.ErrExist if name already exists.
// It is for keys, which are written once and never replaced.
func (d *Dir) WriteOnce(name string, data []byte) error {
	panic("not implemented")
}

// Read returns the contents of the file name. A missing file gives an error
// wrapping fs.ErrNotExist. A file larger than max bytes gives ErrTooLarge and
// is not read. A name that is a symbolic link or not a regular file is
// refused.
func (d *Dir) Read(name string, max int64) ([]byte, error) {
	panic("not implemented")
}

// Remove deletes the file name and flushes the directory. A missing file is
// not an error.
func (d *Dir) Remove(name string) error {
	panic("not implemented")
}
