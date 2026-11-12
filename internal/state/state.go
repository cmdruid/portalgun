// Package state keeps a role's files so that a crash or a full disk cannot
// damage them (SPEC §7): every file is replaced by writing a new one beside
// it and renaming it into place, and a state directory and its files belong
// to their own account alone.
package state

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// Dir is one state directory. Its methods are safe for use by several
// goroutines; two writes of the same name are applied one after the other.
type Dir struct {
	path string

	mu sync.Mutex
	// beforeRename, when not nil, is called with the open temporary file
	// after the data is written and synced, before the rename. An error
	// aborts the write.
	beforeRename func(f *os.File) error
	// writeData, when not nil, replaces the write of data to the
	// temporary file.
	writeData func(f *os.File, data []byte) error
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
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("state: open: %w", err)
	}
	fi, err := os.Lstat(abs)
	if errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(abs, 0o700); err != nil {
			return nil, fmt.Errorf("state: open: %w", err)
		}
		fi, err = os.Lstat(abs)
	}
	if err != nil {
		return nil, fmt.Errorf("state: open: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 {
		return nil, ErrExposed
	}
	entries, err := os.ReadDir(abs)
	if err != nil {
		return nil, fmt.Errorf("state: open: %w", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), tmpPrefix) {
			if err := os.Remove(filepath.Join(abs, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, fmt.Errorf("state: open: %w", err)
			}
		}
	}
	return &Dir{path: abs}, nil
}

// Path returns the directory's absolute path.
func (d *Dir) Path() string {
	return d.path
}

// Sub opens the directory name inside d, under the rules of Open. Keys are
// kept apart from state that changes by giving each a Sub of its own.
func (d *Dir) Sub(name string) (*Dir, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	return Open(filepath.Join(d.path, name))
}

// Write replaces the file name with data. The new contents are written to a
// temporary file in the same directory with mode 0600 and flushed to disk,
// the temporary file is renamed over name, and the directory is flushed. If
// any step fails, the old file is untouched, the temporary file is removed
// and the error is returned: a full disk never leaves a short or empty file
// under name.
func (d *Dir) Write(name string, data []byte) error {
	if err := checkName(name); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	tmp, err := d.writeTemp(name, data)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(d.path, name)); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("state: write: %w", err)
	}
	return d.syncDir()
}

// WriteOnce creates the file name with data, in the same careful way as
// Write, and fails with an error wrapping fs.ErrExist if name already exists.
// It is for keys, which are written once and never replaced.
func (d *Dir) WriteOnce(name string, data []byte) error {
	if err := checkName(name); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	tmp, err := d.writeTemp(name, data)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp) }()
	if err := os.Link(tmp, filepath.Join(d.path, name)); err != nil {
		return fmt.Errorf("state: write once: %w", err)
	}
	return d.syncDir()
}

// Replace replaces the file name, which must already be there, with data,
// in the same careful way as Write. It is for the one deliberate replacement
// of a file that is otherwise written once, such as a key replaced on
// purpose: it never creates the file, and fails with an error wrapping
// fs.ErrNotExist if there is nothing to replace, or with an error if name
// is not a regular file. WriteOnce is unchanged by it.
func (d *Dir) Replace(name string, data []byte) error {
	if err := checkName(name); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	fi, err := os.Lstat(filepath.Join(d.path, name))
	if err != nil {
		return fmt.Errorf("state: replace: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return errors.New("state: replace: not a regular file")
	}
	tmp, err := d.writeTemp(name, data)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(d.path, name)); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("state: replace: %w", err)
	}
	return d.syncDir()
}

// Read returns the contents of the file name. A missing file gives an error
// wrapping fs.ErrNotExist. A file larger than max bytes gives ErrTooLarge and
// is not read. A name that is a symbolic link or not a regular file is
// refused.
func (d *Dir) Read(name string, max int64) ([]byte, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	f, err := os.OpenFile(filepath.Join(d.path, name), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("state: read: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("state: read: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("state: read: not a regular file")
	}
	if fi.Size() > max {
		return nil, ErrTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, fmt.Errorf("state: read: %w", err)
	}
	if int64(len(b)) > max {
		return nil, ErrTooLarge
	}
	return b, nil
}

// Remove deletes the file name and flushes the directory. A missing file is
// not an error.
func (d *Dir) Remove(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := os.Remove(filepath.Join(d.path, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("state: remove: %w", err)
	}
	return d.syncDir()
}

const tmpPrefix = ".tmp-"

func checkName(name string) error {
	if name == "" || len(name) > 100 {
		return ErrName
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '-':
		case c == '.' && i > 0:
		default:
			return ErrName
		}
	}
	return nil
}

// writeTemp writes data to a new synced temporary file and returns its path.
// On failure the temporary file is removed. The caller holds d.mu.
func (d *Dir) writeTemp(name string, data []byte) (string, error) {
	var r [8]byte
	if _, err := rand.Read(r[:]); err != nil {
		return "", fmt.Errorf("state: write: %w", err)
	}
	tmp := filepath.Join(d.path, tmpPrefix+name+"-"+hex.EncodeToString(r[:]))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", fmt.Errorf("state: write: %w", err)
	}
	fail := func(err error) (string, error) {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", fmt.Errorf("state: write: %w", err)
	}
	if d.writeData != nil {
		err = d.writeData(f, data)
	} else {
		_, err = f.Write(data)
	}
	if err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if d.beforeRename != nil {
		if err := d.beforeRename(f); err != nil {
			return fail(err)
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("state: write: %w", err)
	}
	return tmp, nil
}

func (d *Dir) syncDir() error {
	f, err := os.Open(d.path)
	if err != nil {
		return fmt.Errorf("state: sync: %w", err)
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		return fmt.Errorf("state: sync: %w", err)
	}
	return nil
}
