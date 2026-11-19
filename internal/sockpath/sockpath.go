// Package sockpath decides whether blue may use a Unix socket, named by its
// absolute path, as the destination of a portal, and connects to the very
// file it judged (SPEC §6, "Proposed for phase N").
//
// The threat is other local accounts. A socket is judged by a walk of its
// path from "/": each component is opened with O_PATH and O_NOFOLLOW,
// relative to the one before, and looked at with fstat on the descriptor
// opened. No path is ever resolved a second time: the connection is made
// through /proc/self/fd/<n> of the socket's own descriptor, so it reaches
// the inode that was judged even if the path is changed in between, and
// never anything else. A path is never connected to by its name.
//
// The rule is a pure function (Judge) over the facts the walk collects;
// the only code that touches the machine is walk, Open and Connect.
//
// Each refusal is one of grant's fixed words; none repeats the path.
package sockpath

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/cmdruid/portalgun/internal/grant"
)

// RuntimeDir is blue's runtime directory on the private machine. A socket
// may not be under it.
const RuntimeDir = "/run/portal-blue"

// procFD is where the process's open descriptors are reached by number. It
// is a variable only so that a test of this package can make it unusable.
// It is the one exception to the rule against package-level state: it is
// unexported; only this package's own tests assign it; it is never read
// concurrently, because no test in the package runs in parallel (a test of
// the package fails if one calls t.Parallel); and no program can reach it.
var procFD = "/proc/self/fd/"

// FileType is what kind of file fstat found.
type FileType int

// The kinds of file.
const (
	Other FileType = iota
	Socket
	Dir
	Symlink
)

// FileID is a file's device and inode numbers.
type FileID struct {
	Dev, Ino uint64
}

// Step is what the walk found of one component of a path, "/" first: the
// error of its open or fstat (0 if there was none), and else what fstat
// said of the descriptor opened.
type Step struct {
	Errno unix.Errno
	Type  FileType
	UID   uint32
	Perm  uint32 // the 12 permission bits
	ID    FileID
	// Removed is true for a directory whose link count is 0: it has been
	// removed, and is reached only because something holds it, as a bind
	// mount holds the directory it bound ("Proposed for phase P", D-9).
	Removed bool
}

// Own is what blue knows of itself for the rule: its own uid, its own
// directories (absolute, plain: no socket may be at or under one), and their
// file identities (no directory on the way may be one, whatever path leads
// to it: a bind mount or another name of the same directory).
type Own struct {
	UID  uint32
	Dirs []string
	IDs  []FileID
}

// NewOwn makes blue's Own: uid, and its state directory (an absolute path)
// with RuntimeDir. Each directory that can be looked at, now, gives its
// identity; one that cannot is still refused by its path.
func NewOwn(uid uint32, state string) Own {
	o := Own{UID: uid}
	if filepath.IsAbs(state) {
		o.Dirs = append(o.Dirs, filepath.Clean(state))
	}
	o.Dirs = append(o.Dirs, RuntimeDir)
	for _, d := range o.Dirs {
		var st unix.Stat_t
		if err := unix.Stat(d, &st); err == nil {
			o.IDs = append(o.IDs, FileID{Dev: st.Dev, Ino: st.Ino})
		}
	}
	return o
}

// under reports whether path is dir or below it.
func under(path, dir string) bool {
	if dir == "/" {
		return true
	}
	return path == dir || strings.HasPrefix(path, dir+"/")
}

// judgePath is the part of the rule that needs no walk: the path is plain
// (grant.ValidSocketPath; anything else is grant.WordFailed, since no valid
// grant carries it) and not at or under one of blue's own directories.
func judgePath(path string, own Own) string {
	if !grant.ValidSocketPath(path) {
		return grant.WordFailed
	}
	for _, d := range own.Dirs {
		if under(path, d) {
			return grant.WordOwnDirectory
		}
	}
	return ""
}

// errnoWord is the word of an open or fstat that failed.
func errnoWord(e unix.Errno) string {
	switch e {
	case unix.ENOENT:
		return grant.WordMissing
	case unix.EACCES:
		return grant.WordNotReachable
	case unix.ELOOP:
		return grant.WordSymlink
	case unix.ENOTDIR:
		return grant.WordNotDirectory
	}
	return grant.WordFailed
}

// Judge is the rule of a socket's path (SPEC §6, "Proposed for phase N",
// N-25), over steps, what the walk of path found: one Step for "/" and one
// for each component after it, in order, ending early at the first that
// failed or was not a directory. In this order:
//
//  1. path not plain (grant.ValidSocketPath), or at or under one of blue's
//     own directories: WordFailed, WordOwnDirectory;
//  2. each step from "/": an error by errnoWord (ENOENT missing, EACCES not
//     reachable, ELOOP symbolic link, ENOTDIR not a directory, any other
//     failed), except that ENOENT in a directory that has been removed
//     (Step.Removed) is directory replaced ("Proposed for phase P", D-9);
//     a symbolic link; a component before the last that is not a
//     directory; a directory that is one of blue's own (by identity);
//  3. the last component: not a socket; owned by root; owned by blue's own
//     uid;
//  4. every directory from "/" down: owned by neither root nor the
//     socket's owner (directory owner); writable by group or others
//     (directory writable; an ACL's mask shows in the group bits and is
//     refused alike);
//  5. otherwise WordOK.
//
// Steps that do not cover the path, with no step failing, are WordFailed.
func Judge(path string, own Own, steps []Step) string {
	if w := judgePath(path, own); w != "" {
		return w
	}
	comps := strings.Split(path[1:], "/")
	if len(steps) == 0 || len(steps) > len(comps)+1 {
		return grant.WordFailed
	}
	for i, s := range steps {
		if s.Errno != 0 {
			if s.Errno == unix.ENOENT && i > 0 && steps[i-1].Type == Dir && steps[i-1].Removed {
				return grant.WordDirectoryReplaced
			}
			return errnoWord(s.Errno)
		}
		if s.Type == Symlink {
			return grant.WordSymlink
		}
		if i < len(comps) && s.Type != Dir {
			return grant.WordNotDirectory
		}
		if s.Type == Dir {
			for _, id := range own.IDs {
				if s.ID == id {
					return grant.WordOwnDirectory
				}
			}
		}
	}
	if len(steps) != len(comps)+1 {
		return grant.WordFailed
	}
	last := steps[len(steps)-1]
	switch {
	case last.Type != Socket:
		return grant.WordNotSocket
	case last.UID == 0:
		return grant.WordOwnedByRoot
	case last.UID == own.UID:
		return grant.WordOwnedByBlue
	}
	for _, d := range steps[:len(steps)-1] {
		if d.UID != 0 && d.UID != last.UID {
			return grant.WordDirectoryOwner
		}
	}
	for _, d := range steps[:len(steps)-1] {
		if d.Perm&0o022 != 0 {
			return grant.WordDirectoryWritable
		}
	}
	return grant.WordOK
}

// errnoOf is err's errno, or EIO if it carries none.
func errnoOf(err error) unix.Errno {
	var e unix.Errno
	if errors.As(err, &e) {
		return e
	}
	return unix.EIO
}

// stepOf looks at fd with fstat.
func stepOf(fd int) Step {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return Step{Errno: errnoOf(err)}
	}
	s := Step{UID: st.Uid, Perm: st.Mode & 0o7777, ID: FileID{Dev: st.Dev, Ino: st.Ino}}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFSOCK:
		s.Type = Socket
	case unix.S_IFDIR:
		s.Type = Dir
		s.Removed = st.Nlink == 0
	case unix.S_IFLNK:
		s.Type = Symlink
	}
	return s
}

// walk opens "/" and then each component of path (a plain absolute path)
// relative to the one before, with O_PATH|O_NOFOLLOW, and looks at each
// descriptor with fstat. It stops after the first step that failed or is
// not a directory. It returns the steps and every descriptor it opened, in
// order, which the caller closes.
func walk(path string) ([]Step, []int) {
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return []Step{{Errno: errnoOf(err)}}, nil
	}
	return walkOn([]Step{stepOf(fd)}, []int{fd}, strings.Split(path[1:], "/"))
}

// walkOn goes on with a walk whose last descriptor is the last of fds: it
// opens each of comps in turn, relative to the one before, as walk does,
// and stops at the same points.
func walkOn(steps []Step, fds []int, comps []string) ([]Step, []int) {
	for _, c := range comps {
		if s := steps[len(steps)-1]; s.Errno != 0 || s.Type != Dir {
			break
		}
		next, err := unix.Openat(fds[len(fds)-1], c, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			steps = append(steps, Step{Errno: errnoOf(err)})
			break
		}
		fds = append(fds, next)
		steps = append(steps, stepOf(next))
	}
	return steps, fds
}

// Opened is a socket file whose path passed the rule, held open by its
// O_PATH descriptor, with the descriptors of the directories above it.
type Opened struct {
	fds []int
}

// Open walks path and judges it (Judge). If it passes it returns the socket
// file, held open, and WordOK; the caller connects to it with Connect and
// then closes it. Otherwise it returns nil and the refusal's word, with
// every descriptor closed. Nothing is resolved by name after the walk.
func Open(path string, own Own) (*Opened, string) {
	if w := judgePath(path, own); w != "" {
		return nil, w
	}
	steps, fds := walk(path)
	o := &Opened{fds: fds}
	if w := Judge(path, own, steps); w != grant.WordOK {
		o.Close()
		return nil, w
	}
	return o, grant.WordOK
}

// Close closes every descriptor of the walk. It may be called more than
// once.
func (o *Opened) Close() {
	for _, fd := range o.fds {
		_ = unix.Close(fd)
	}
	o.fds = nil
}

// Connect opens a stream connection to the socket file that was judged,
// through /proc/self/fd/<n> of its own descriptor and by no other way,
// within ctx. It returns the connection and WordOK, or nil and the word:
// nothing listening (ECONNREFUSED), not reachable (EACCES: blue may not
// write the socket), timed out (ctx ended), failed (anything else,
// /proc/self/fd not usable among it). Connect does not close o.
func (o *Opened) Connect(ctx context.Context) (net.Conn, string) {
	if len(o.fds) == 0 {
		return nil, grant.WordFailed
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", procFD+strconv.Itoa(o.fds[len(o.fds)-1]))
	if err == nil {
		return c, grant.WordOK
	}
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return nil, grant.WordNothingListening
	case errors.Is(err, syscall.EACCES):
		return nil, grant.WordNotReachable
	case ctx.Err() != nil, errors.As(err, &ne) && ne.Timeout():
		return nil, grant.WordTimedOut
	}
	return nil, grant.WordFailed
}

// ProcUsable reports whether the process's descriptors can be reached by
// number (procFD): a descriptor of "/" opened with O_PATH is the same file
// through it. Without that no socket can be connected to; blue says so once
// when it starts.
func ProcUsable() bool {
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	var a, b unix.Stat_t
	if unix.Fstat(fd, &a) != nil || unix.Stat(procFD+strconv.Itoa(fd), &b) != nil {
		return false
	}
	return a.Dev == b.Dev && a.Ino == b.Ino
}
