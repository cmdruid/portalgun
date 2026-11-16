// Package sockpath decides whether blue may use a Unix socket as the
// destination of a name (SPEC §6, "Proposed for phase K").
//
// Blue's installation makes one directory of sockets: owned by blue's
// account, its group a group with no member but blue's account, with the
// set-group-ID and sticky bits (mode 3733), so any account can make a file
// in it and none but blue can list it. A service makes <name>.sock there
// and sets its mode to 0660; the file takes the directory's group.
//
// The threat is other local accounts: they can make files in the directory,
// so anything found there is untrusted until judged. Every rule here is a
// pure function over facts; the only code that touches the machine is
// Lstat. Whose process accepted the connection is asked of the kernel
// separately, after connecting; that is not this package's job.
//
// A name is one label and the directory is absolute, so a socket in the
// abstract namespace cannot be named with this API at all.
//
// Errors are fixed sentences; they never contain a path, a name or the
// contents of a file.
package sockpath

import (
	"errors"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// DefaultDir is the directory of sockets on the private machine.
const DefaultDir = "/run/portal-blue-sockets"

// MaxAccountFile is the most bytes of a passwd or group file CheckGroup reads.
const MaxAccountFile = 1 << 20

const maxPathLen = 107 // the kernel's limit for a socket path

// DirMode is the permission bits of the directory of sockets.
const DirMode = 0o3733

// FileType is what kind of file lstat found.
type FileType int

// The kinds of file.
const (
	Other FileType = iota
	Socket
	Dir
	Symlink
	Regular
)

// Facts is what lstat says about one file (never following a link).
type Facts struct {
	Type     FileType
	UID, GID uint32
	Perm     uint32 // the 12 permission bits, including set-ID and sticky
}

// The refusals.
var (
	ErrDirNotDir    = errors.New("the directory of sockets is not a directory")
	ErrDirOwner     = errors.New("the directory of sockets is not blue's")
	ErrDirGroup     = errors.New("the directory of sockets is not in the socket group")
	ErrDirMode      = errors.New("the directory of sockets does not have mode 3733")
	ErrNotSocket    = errors.New("the file is not a socket")
	ErrOwner        = errors.New("the socket does not belong to the name's account")
	ErrGroup        = errors.New("the socket is not in the socket group")
	ErrOpenToOthers = errors.New("the socket is open to others")
	ErrClosedToBlue = errors.New("the socket is closed to its group")
	ErrSpecialBits  = errors.New("the socket has a set-user-ID, set-group-ID or sticky bit")
	ErrGroupMembers = errors.New("the socket group has a member other than blue's account")
	ErrAccountFiles = errors.New("the account files cannot be read as expected")
	ErrSymlinks     = errors.New("the kernel does not protect symlinks in sticky directories (fs.protected_symlinks is not 1)")
)

// ProtectedSymlinksPath is the kernel's setting that keeps a process from
// following a link, in a sticky directory that others may write, whose
// owner is neither the process's nor the directory's.
const ProtectedSymlinksPath = "/proc/sys/fs/protected_symlinks"

// CheckProtectedSymlinks judges the kernel's setting fs.protected_symlinks,
// as read from ProtectedSymlinksPath (b; ok false if it could not be read).
// Blue looks at a socket's file and then connects to its path, and the
// connection follows a link: an account that owns a socket could put a
// link in its place between the two. The directory of sockets is sticky and
// open to all, so with the setting at 1 the kernel refuses to follow such a
// link. Anything but the value 1, with or without a final newline, refuses.
func CheckProtectedSymlinks(b []byte, ok bool) error {
	if !ok {
		return ErrSymlinks
	}
	if s := string(b); s != "1" && s != "1\n" {
		return ErrSymlinks
	}
	return nil
}

// ValidName reports whether s may name a socket:
// ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$
func ValidName(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		if !alnum && (c != '-' || i == 0 || i == len(s)-1) {
			return false
		}
	}
	return true
}

// File returns the socket's path, dir + "/" + name + ".sock". ok is false
// for an invalid name, a dir that is not absolute and plain (begins with
// "/", no empty, "." or ".." segment, bytes 0x21 to 0x7E only), or a result
// longer than 107 bytes.
func File(dir, name string) (path string, ok bool) {
	if !ValidName(name) || !plainDir(dir) {
		return "", false
	}
	path = dir + "/" + name + ".sock"
	if len(path) > maxPathLen {
		return "", false
	}
	return path, true
}

func plainDir(dir string) bool {
	if len(dir) < 2 || dir[0] != '/' {
		return false // "/" alone would leave an empty segment after the join
	}
	for i := 0; i < len(dir); i++ {
		if dir[i] < 0x21 || dir[i] > 0x7e {
			return false
		}
	}
	for seg := range strings.SplitSeq(dir[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// CheckDir judges the directory of sockets: a directory (not a link),
// owned by blueUID, in group sockGID, with permission bits exactly 3733.
func CheckDir(d Facts, blueUID, sockGID uint32) error {
	switch {
	case d.Type != Dir:
		return ErrDirNotDir
	case d.UID != blueUID:
		return ErrDirOwner
	case d.GID != sockGID:
		return ErrDirGroup
	case d.Perm != DirMode:
		return ErrDirMode
	}
	return nil
}

// CheckFile judges a socket file found in the directory, at every
// connection.
func CheckFile(f Facts, owner, sockGID uint32) error {
	switch {
	case f.Type != Socket:
		return ErrNotSocket
	case f.UID != owner || owner == 0 || owner == 65534:
		return ErrOwner
	case f.GID != sockGID:
		return ErrGroup
	case f.Perm&0o007 != 0:
		return ErrOpenToOthers
	case f.Perm&0o7000 != 0:
		return ErrSpecialBits
	case f.Perm&0o060 != 0o060:
		return ErrClosedToBlue
	}
	return nil
}

// CheckGroup judges, from the contents of the account files, that group
// sockGID has no member but blue's account.
func CheckGroup(passwd, group []byte, sockGID uint32, blueName string, blueUID uint32) error {
	if blueName == "" || len(passwd) > MaxAccountFile || len(group) > MaxAccountFile {
		return ErrAccountFiles
	}
	entries := 0
	for line := range strings.SplitSeq(string(group), "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) != 4 {
			return ErrAccountFiles
		}
		n, ok := number(f[2])
		if !ok {
			return ErrAccountFiles
		}
		if n != sockGID {
			continue
		}
		entries++
		if f[3] != "" && f[3] != blueName {
			return ErrGroupMembers
		}
	}
	named, numbered, match := 0, 0, false
	for line := range strings.SplitSeq(string(passwd), "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) != 7 {
			return ErrAccountFiles
		}
		uid, ok1 := number(f[2])
		gid, ok2 := number(f[3])
		if !ok1 || !ok2 {
			return ErrAccountFiles
		}
		if gid == sockGID {
			return ErrGroupMembers
		}
		if f[0] == blueName {
			named++
			match = uid == blueUID
		}
		if uid == blueUID {
			numbered++
		}
	}
	if entries != 1 || named != 1 || numbered != 1 || !match {
		return ErrAccountFiles
	}
	return nil
}

// number reads s as decimal digits alone, fitting 32 bits.
func number(s string) (uint32, bool) {
	if s == "" || len(s) > 10 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 10, 32)
	return uint32(v), err == nil
}

// Lstat gathers Facts for path with lstat, never following a link.
func Lstat(path string) (Facts, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return Facts{}, err
	}
	f := Facts{UID: st.Uid, GID: st.Gid}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFSOCK:
		f.Type = Socket
	case unix.S_IFDIR:
		f.Type = Dir
	case unix.S_IFLNK:
		f.Type = Symlink
	case unix.S_IFREG:
		f.Type = Regular
	}
	f.Perm = uint32(st.Mode & 0o7777)
	return f, nil
}
