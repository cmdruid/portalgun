package blue

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/sockpath"
)

// What lies in the directory of sockets. The directory is writable by every
// account (mode 3733) and listable by blue alone: an account can fill it
// with files, or make <name>.sock before the name's owner does, so that the
// owner's service cannot bind (it gets no traffic for it, but the owner
// loses the name). Blue is the only account but root that can see this. At
// each look at the directory (socketsLook) that passes, while the grant
// last accepted has a socket entry, blue lists the directory, classifies
// each file (sockClassOf), logs a summary when it changes, and raises
// "sockets strays" while what it found warrants it (strayAlarm). It removes
// nothing: a removal in a directory hostile accounts write to races with
// the owner's own bind; root cleans it.
//
// The listing is hostile input: at most maxSockDirNames names are read;
// a name that is not a valid socket name and ".sock" is a stray without
// further look; a file is looked at with lstat only (never followed, never
// opened); and no name of a stray ever reaches the log, since a hostile
// account chose it.

const (
	// maxSockDirNames is the most names of the directory read at one look;
	// a directory that holds more is itself a finding (sockLook.cut).
	maxSockDirNames = 4096
	// strayAllowance is how many strays the directory may hold before the
	// alarm is raised: a few leftovers (a service's old socket after its
	// name left the grant) are not worth waking anyone.
	strayAllowance = 16
	// sockSuffix ends the file of every socket.
	sockSuffix = ".sock"
)

// sockClass is what one file in the directory of sockets is.
type sockClass int

const (
	// sockExpected: the file of a granted socket name, a socket, owned by
	// that name's owner and of the right mode and group.
	sockExpected sockClass = iota
	// sockMisplaced: the file of a granted socket name that is not its
	// owner's: another account made it first, or the account changed.
	sockMisplaced
	// sockNotYours: the owner's own socket that fails the rule of mode or
	// group: the service's mistake, reported at each connection already.
	sockNotYours
	// sockStray: anything else: a name no entry has, or not a socket (a
	// regular file, a directory, a link).
	sockStray
)

// sockFileName is the socket name of a file in the directory, if the file's
// name is a valid socket name and ".sock". It is a pure function.
func sockFileName(file string) (string, bool) {
	name, ok := strings.CutSuffix(file, sockSuffix)
	if !ok || !sockpath.ValidName(name) {
		return "", false
	}
	return name, true
}

// sockOwners is, for each socket name of g's entries, the accounts that
// own it (Grant.Owner: an unlisted portal's own account when it has one,
// else the wildcard's for a fixed name; an entry with no account grants no
// one a socket). It is a pure function.
func sockOwners(g *grant.Grant) map[string][]uint32 {
	out := make(map[string][]uint32)
	if g == nil {
		return out
	}
	for i := range g.Entries {
		e := &g.Entries[i]
		acct := g.Owner(e)
		if e.Socket == "" || acct == nil {
			continue
		}
		if !slices.Contains(out[e.Socket], acct.UID) {
			out[e.Socket] = append(out[e.Socket], acct.UID)
		}
	}
	return out
}

// sockClassOf is the rule for one file of a granted socket name, with the
// facts lstat gave of it, owners the accounts the grant gives that name and
// gid the directory's group: not a socket is a stray; a socket that is not
// an owner's is misplaced; an owner's that fails sockpath.CheckFile is
// not ours to fix; otherwise expected. A file whose name is not granted is
// a stray and is never looked at (sockFileName, sockOwners). It is a pure
// function.
func sockClassOf(f sockpath.Facts, owners []uint32, gid uint32) sockClass {
	if f.Type != sockpath.Socket {
		return sockStray
	}
	if !slices.Contains(owners, f.UID) {
		return sockMisplaced
	}
	if sockpath.CheckFile(f, f.UID, gid) != nil {
		return sockNotYours
	}
	return sockExpected
}

// sockMisplacement is one misplaced socket: its name, which is public (the
// grant's), and the account found owning its file.
type sockMisplacement struct {
	name string
	uid  uint32
}

// sockLook is what one listing of the directory found: the count of each
// class, the misplaced sockets themselves (sorted), and whether the
// listing was cut short at maxSockDirNames names.
type sockLook struct {
	expected, notYours, strays int
	misplaced                  []sockMisplacement
	cut                        bool
}

// troubleEqual reports whether a and b found the same trouble: the
// expected sockets come and go with their services, and alone change
// nothing worth a log line.
func (a sockLook) troubleEqual(b sockLook) bool {
	return a.notYours == b.notYours && a.strays == b.strays && a.cut == b.cut &&
		slices.Equal(a.misplaced, b.misplaced)
}

// clean reports whether the look found nothing out of place.
func (a sockLook) clean() bool {
	return a.notYours == 0 && a.strays == 0 && !a.cut && len(a.misplaced) == 0
}

// strayAlarm is the rule of the "sockets strays" alarm: its cause is
// present while a misplaced socket is found, more than strayAllowance
// strays, or a listing cut short. It is a pure function.
func strayAlarm(l sockLook) bool {
	return len(l.misplaced) > 0 || l.strays > strayAllowance || l.cut
}

// misplacedText is the misplaced sockets for the log: "name uid" pairs,
// separated by commas. Only granted names and numbers are in it.
func misplacedText(m []sockMisplacement) string {
	parts := make([]string, len(m))
	for i, x := range m {
		parts[i] = x.name + " " + strconv.FormatUint(uint64(x.uid), 10)
	}
	return strings.Join(parts, ", ")
}

// errSockDirList is a directory of sockets that could not be listed.
var errSockDirList = errors.New("blue: the directory of sockets cannot be listed")

// lookSockDir lists dir, at most maxSockDirNames names, and classifies
// each file against owners (sockOwners) and gid, the directory's group. It
// opens the directory alone (never following a link to it) and looks at
// each file with lstat; a file that is gone by then is passed over.
func lookSockDir(dir string, owners map[string][]uint32, gid uint32) (sockLook, error) {
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return sockLook{}, errSockDirList
	}
	defer d.Close()
	files, err := d.Readdirnames(maxSockDirNames + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return sockLook{}, errSockDirList
	}
	var l sockLook
	if len(files) > maxSockDirNames {
		files, l.cut = files[:maxSockDirNames], true
	}
	for _, file := range files {
		name, ok := sockFileName(file)
		granted := owners[name]
		if !ok || len(granted) == 0 {
			l.strays++
			continue
		}
		f, err := sockpath.Lstat(dir + "/" + file)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			l.strays++
			continue
		}
		switch sockClassOf(f, granted, gid) {
		case sockExpected:
			l.expected++
		case sockMisplaced:
			l.misplaced = append(l.misplaced, sockMisplacement{name: name, uid: f.UID})
		case sockNotYours:
			l.notYours++
		default:
			l.strays++
		}
	}
	slices.SortFunc(l.misplaced, func(a, b sockMisplacement) int {
		if c := strings.Compare(a.name, b.name); c != 0 {
			return c
		}
		return int(int64(a.uid) - int64(b.uid))
	})
	return l, nil
}

// sockStraysLook lists the directory of sockets, which passed with group
// gid, against the grant g, logs what it found when its trouble differs
// from what the log last said, and judges the "sockets strays" alarm. With
// no socket entry in g, or a directory that did not pass (look false),
// nothing is listed and the alarm's cause is absent.
func (p *portal) sockStraysLook(g *grant.Grant, look bool, gid uint32) {
	var l sockLook
	listed := false
	if look && hasSocket(g) {
		var err error
		l, err = lookSockDir(p.cfg.socketsDir(), sockOwners(g), gid)
		if err != nil {
			// A directory that passed but cannot be listed is as one cut
			// short: blue cannot say what is in it.
			l = sockLook{cut: true}
		}
		listed = true
	}
	p.judge.Lock()
	said := p.straysSaid
	tell := listed && ((said == nil && !l.clean()) || (said != nil && !said.troubleEqual(l)))
	if tell {
		p.straysSaid = &l
	}
	p.judge.Unlock()
	if tell {
		if l.clean() {
			p.log.Info("the directory of sockets holds only granted sockets", "expected", l.expected)
		} else {
			p.log.Warn("the directory of sockets holds files that are not granted sockets",
				"expected", l.expected, "misplaced", len(l.misplaced), "not_yours", l.notYours,
				"strays", l.strays, "cut_short", l.cut, "misplaced_sockets", misplacedText(l.misplaced))
		}
	}
	p.alarmCondition(alarmSockets, socketsStrays, listed && strayAlarm(l), p.clock.Elapsed())
}
