package blue

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/sockpath"
)

// A Unix socket as a destination (SPEC §6, "Proposed for phase K"): the
// admin names a socket, one label, that stands for <name>.sock in blue's
// directory of sockets. The directory is judged with the account files
// (socketDirOf) when blue starts, when a grant first brings a socket entry,
// and with the account file's look every AccountsEvery; while it does not
// pass, every request to a socket destination is refused and "owner unknown"
// is raised (standing rule 8: a check that cannot be made refuses). Every
// connection to a socket is judged before a byte is sent on it
// (socketDialer.open): the file, then the kernel's word on who accepted.

// The group file (SPEC §6: the socket group has no member but blue's
// account).
const groupFilePath = "/etc/group"

// The reasons a connection to a socket is refused, for the log; fixed
// words, never a path or a name.
const (
	// sockReasonDir: the directory of sockets did not pass at its last
	// look, or has not been looked at. Raises "owner unknown".
	sockReasonDir = "the directory of sockets cannot be used"
	// sockReasonNoOwner: the name has no account, and a socket's owner
	// must be named.
	sockReasonNoOwner = "the name has no account to own its socket"
	// sockReasonMissing: no file of the socket's name; refused as a port
	// that nothing takes connections on.
	sockReasonMissing = "no such socket"
	// sockReasonUnread: the file cannot be looked at. Raises "owner
	// unknown".
	sockReasonUnread       = "the socket cannot be looked at"
	sockReasonNotSocket    = "the file is not a socket"
	sockReasonNotYours     = "socket is not the name's account's"
	sockReasonGroup        = "socket is not in the directory's group"
	sockReasonOpenToOthers = "socket open to others"
	sockReasonSpecialBits  = "socket has a set-id or sticky bit"
	sockReasonClosedToBlue = "socket closed to blue"
)

// socketDir is what blue knows of its directory of sockets at its last
// look: whether it passed, the directory's group, which every socket in it
// must have, and, if it did not pass, a fixed reason. Once published it is
// never changed.
type socketDir struct {
	ok     bool
	gid    uint32
	reason string
}

// socketDirOf is the rule for the directory of sockets and the account
// files (SPEC §6, "Proposed for phase K"): the directory's own facts (dir,
// read with lstat; lstatErr if they could not be read) must pass
// sockpath.CheckDir as blue's (self) with the directory's group; the
// account file (passwd) and the group file must have been read; blue's
// account must have a name (accountNamed); and the group must have no
// member but blue's account (sockpath.CheckGroup); and the kernel's
// fs.protected_symlinks (symlinks, symlinksOK false if it could not be
// read) must be 1 (sockpath.CheckProtectedSymlinks, SPEC §6, "Proposed for
// phase M"), since a connection to a socket follows a link put in the
// file's place after it was looked at. It returns the directory's group
// with ok, or a fixed reason. It is a pure function.
func socketDirOf(dir sockpath.Facts, lstatErr error, passwd []byte, passwdOK bool, group []byte, groupOK bool, symlinks []byte, symlinksOK bool, self uint32) socketDir {
	switch {
	case lstatErr != nil:
		return socketDir{reason: "the directory of sockets cannot be looked at"}
	case !passwdOK || !groupOK:
		return socketDir{reason: "the account files cannot be read"}
	}
	if err := sockpath.CheckDir(dir, self, dir.GID); err != nil {
		// sockpath's refusals are fixed sentences that name nothing.
		return socketDir{reason: err.Error()}
	}
	name, ok := accountNamed(passwd, self)
	if !ok {
		return socketDir{reason: "blue's account cannot be named"}
	}
	if err := sockpath.CheckGroup(passwd, group, dir.GID, name, self); err != nil {
		return socketDir{reason: err.Error()}
	}
	if err := sockpath.CheckProtectedSymlinks(symlinks, symlinksOK); err != nil {
		return socketDir{reason: err.Error()}
	}
	return socketDir{ok: true, gid: dir.GID}
}

// socketFileReason is the reason for a refusal of sockpath.CheckFile: one
// of the fixed words above.
func socketFileReason(err error) string {
	switch {
	case errors.Is(err, sockpath.ErrNotSocket):
		return sockReasonNotSocket
	case errors.Is(err, sockpath.ErrOwner):
		return sockReasonNotYours
	case errors.Is(err, sockpath.ErrGroup):
		return sockReasonGroup
	case errors.Is(err, sockpath.ErrOpenToOthers):
		return sockReasonOpenToOthers
	case errors.Is(err, sockpath.ErrSpecialBits):
		return sockReasonSpecialBits
	case errors.Is(err, sockpath.ErrClosedToBlue):
		return sockReasonClosedToBlue
	}
	return sockReasonNotSocket
}

// socketsDir is Config.SocketDir, with its default.
func (c Config) socketsDir() string {
	if c.SocketDir == "" {
		return sockpath.DefaultDir
	}
	return c.SocketDir
}

// readGroupFile reads /etc/group as readAccountFile reads /etc/passwd.
func readGroupFile() ([]byte, error) {
	f, err := os.OpenFile(groupFilePath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxAccountFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxAccountFile {
		return nil, errors.New("blue: the group file is too large")
	}
	return b, nil
}

// maxProtectedSymlinks is the most blue reads of the kernel's setting: a
// digit and a newline, with room to spare.
const maxProtectedSymlinks = 64

// readProtectedSymlinks reads the kernel's fs.protected_symlinks from
// sockpath.ProtectedSymlinksPath, with a small limit.
func readProtectedSymlinks() ([]byte, error) {
	f, err := os.Open(sockpath.ProtectedSymlinksPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxProtectedSymlinks))
}

// protectedSymlinks reads the kernel's fs.protected_symlinks, by
// Config.ProtectedSymlinks or from the kernel, and says whether it could.
func (p *portal) protectedSymlinks() ([]byte, bool) {
	read := p.cfg.ProtectedSymlinks
	if read == nil {
		read = readProtectedSymlinks
	}
	b, err := read()
	if err != nil {
		return nil, false
	}
	return b, true
}

// readGroups reads the group file, by Config.GroupFile or from /etc/group,
// and says whether it could.
func (p *portal) readGroups() ([]byte, bool) {
	read := p.cfg.GroupFile
	if read == nil {
		read = readGroupFile
	}
	b, err := read()
	if err != nil {
		return nil, false
	}
	return b, true
}

// hasSocket reports whether g has an entry whose destination is a socket.
func hasSocket(g *grant.Grant) bool {
	if g == nil {
		return false
	}
	for i := range g.Entries {
		if g.Entries[i].Socket != "" {
			return true
		}
	}
	return false
}

// socketsLook looks at the directory of sockets and the account files
// (socketDirOf), with passwd the account file as just read, and publishes
// what it found. What it found is logged, by its fixed reason, when it
// differs from what the log last said and the grant last accepted has a
// socket entry: a machine that has no socket destination is not told about
// a directory it does not use.
func (p *portal) socketsLook(passwd []byte, passwdOK bool) {
	facts, lerr := sockpath.Lstat(p.cfg.socketsDir())
	group, groupOK := p.readGroups()
	symlinks, symlinksOK := p.protectedSymlinks()
	next := socketDirOf(facts, lerr, passwd, passwdOK, group, groupOK, symlinks, symlinksOK, p.selfUID())
	p.sockDir.Store(&next)
	p.judge.Lock()
	said := p.sockSaid
	tell := hasSocket(p.accepted) && (said == nil || *said != next)
	if tell {
		p.sockSaid = &next
	}
	p.judge.Unlock()
	if !tell {
		return
	}
	if next.ok {
		p.log.Info("the directory of sockets passes; socket destinations are served")
		return
	}
	p.log.Warn("the directory of sockets does not pass; no socket destination is served", "reason", next.reason)
}

// socketDialer opens connections to the sockets of blue's directory, and
// judges each before it is returned. Its pieces are given by its caller: the
// directory and what blue knows of it, the look at a file, and the opening
// of a connection.
type socketDialer struct {
	path        string
	dir         func() *socketDir
	lstat       func(path string) (sockpath.Facts, error)
	dial        func(ctx context.Context, path string) (net.Conn, error)
	connectWait time.Duration
}

// open is the rule of a connection to a socket (SPEC §6, "Proposed for
// phase K"), at every connection and before a byte is sent: the directory
// passed at its last look (sockReasonDir); the name has an owner
// (sockReasonNoOwner); the file of the socket's name, looked at without
// following a link, is a socket of the owner's, in the directory's group,
// open to its group and closed to others (sockpath.CheckFile); and the
// connection opens within the dialer's connectWait. It returns the
// connection with nothing sent on it, or nil and the reason.
func (s socketDialer) open(ctx context.Context, name string, owner uint32, owned bool) (net.Conn, string) {
	var d *socketDir
	if s.dir != nil {
		d = s.dir()
	}
	if d == nil || !d.ok {
		return nil, sockReasonDir
	}
	if !owned {
		return nil, sockReasonNoOwner
	}
	path, ok := sockpath.File(s.path, name)
	if !ok {
		return nil, sockReasonDir
	}
	f, err := s.lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, sockReasonMissing
	case err != nil:
		return nil, sockReasonUnread
	}
	if err := sockpath.CheckFile(f, owner, d.gid); err != nil {
		return nil, socketFileReason(err)
	}
	wait := s.connectWait
	if wait <= 0 {
		wait = defaultConnectWait
	}
	dctx, cancel := context.WithTimeout(ctx, wait)
	c, err := s.dial(dctx, path)
	cancel()
	if err != nil {
		return nil, reasonNoTaker
	}
	return c, ""
}

// dialUnix connects to the socket at path, as the forwarder does.
func dialUnix(ctx context.Context, path string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", path)
}

// socketDialer is the forwarder's socketDialer: the configured directory
// and what blue last found of it, a real lstat and a real connection.
func (p *portal) socketDialer() socketDialer {
	return socketDialer{
		path:  p.cfg.socketsDir(),
		dir:   p.sockDir.Load,
		lstat: sockpath.Lstat,
		dial:  dialUnix,
	}
}
