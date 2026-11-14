package blue

import (
	"encoding/binary"
	"errors"
	"math"
	"net"
	"os"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// The kernel's question about one Unix socket (SPEC §6, "Proposed for phase
// K": a socket's owner is the account whose process accepted): blue asks the
// kernel, by netlink (NETLINK_SOCK_DIAG, SOCK_DIAG_BY_FAMILY, an exact
// lookup by inode and never a dump), for one Unix socket, with the inode of
// the socket at its other end and the number of the account that owns it.
// It asks first about its own end of a connection, whose inode it knows from
// its own descriptor, and then about the socket that end names as its peer
// (socketDialer). The socket and its errors are the library's
// (github.com/mdlayher/netlink), as for a port (kernelPeer); blue's own part
// is the question's 24 bytes (unixQuestion) and the answer's reading
// (parseUnixPeer), both pure functions.

// UnixSocket is what the kernel says of one Unix socket: its inode, its
// state (the kernel's numbering: TCPEstablished for a connected stream
// socket), the inode of the socket at its other end, if the kernel gave one
// (0 while that socket has not been accepted: no process holds it yet), and
// the number of the account that owns it, if the kernel gave one.
type UnixSocket struct {
	Inode   uint32
	State   uint8
	Peer    uint32
	HasPeer bool
	UID     uint32
	HasUID  bool
}

// The question's and the answer's forms (linux/unix_diag.h).
const (
	// unixQuestionLen is the size of struct unix_diag_req.
	unixQuestionLen = 24
	// unixAnswerLen is the size of struct unix_diag_msg, which begins the
	// answer; attributes follow it.
	unixAnswerLen = 16
	// maxUnixAnswer is the most an answer may hold, attributes included;
	// the two asked for take 16 bytes.
	maxUnixAnswer = 1024
	// udiagShowPeer and udiagShowUID ask for the peer's inode and the
	// owner's number (UDIAG_SHOW_PEER, UDIAG_SHOW_UID).
	udiagShowPeer = 1 << 2
	udiagShowUID  = 1 << 6
	// unixDiagPeer and unixDiagUID are the attributes that carry them
	// (UNIX_DIAG_PEER, UNIX_DIAG_UID), each a 32-bit number.
	unixDiagPeer = 2
	unixDiagUID  = 7
	// unixAllStates asks for a socket in any state.
	unixAllStates = 0xffffffff
)

// errUnixAnswer is an answer about a Unix socket that blue does not read:
// cut short, too long, of another family, or with an attribute it asks for
// that is malformed or given twice. Its text is fixed.
var errUnixAnswer = errors.New("blue: the kernel's answer about the socket does not parse")

// unixQuestion is the question about the Unix socket whose inode is ino:
// struct unix_diag_req for AF_UNIX, any state, that inode, asking for the
// peer's inode and the owner's number, with no cookie (both halves
// 0xffffffff: the socket is found by its inode alone). An inode of 0 names
// no socket. It is a pure function.
func unixQuestion(ino uint32) ([]byte, bool) {
	if ino == 0 {
		return nil, false
	}
	b := make([]byte, unixQuestionLen)
	b[0] = unix.AF_UNIX
	b[1] = 0 // protocol
	binary.NativeEndian.PutUint32(b[4:], unixAllStates)
	binary.NativeEndian.PutUint32(b[8:], ino)
	binary.NativeEndian.PutUint32(b[12:], udiagShowPeer|udiagShowUID)
	binary.NativeEndian.PutUint32(b[16:], peerNoCookie)
	binary.NativeEndian.PutUint32(b[20:], peerNoCookie)
	return b, true
}

// parseUnixPeer reads the kernel's answer, the data of one
// SOCK_DIAG_BY_FAMILY message: struct unix_diag_msg, 16 bytes, then
// attributes. It must be at least 16 bytes and at most maxUnixAnswer, of the
// family AF_UNIX. Each attribute must fit in what is left, with a length of
// at least its own 4-byte head; UNIX_DIAG_PEER and UNIX_DIAG_UID must each
// carry exactly 4 bytes and appear at most once; other attributes are
// passed over. Nothing is judged here (unixMineVerdict, unixPeerVerdict).
// It is a pure function.
func parseUnixPeer(b []byte) (UnixSocket, error) {
	if len(b) < unixAnswerLen || len(b) > maxUnixAnswer || b[0] != unix.AF_UNIX {
		return UnixSocket{}, errUnixAnswer
	}
	s := UnixSocket{State: b[2], Inode: binary.NativeEndian.Uint32(b[4:])}
	a := b[unixAnswerLen:]
	for len(a) > 0 {
		if len(a) < 4 {
			return UnixSocket{}, errUnixAnswer
		}
		l := int(binary.NativeEndian.Uint16(a))
		t := binary.NativeEndian.Uint16(a[2:])
		if l < 4 || l > len(a) {
			return UnixSocket{}, errUnixAnswer
		}
		v := a[4:l]
		switch t {
		case unixDiagPeer:
			if len(v) != 4 || s.HasPeer {
				return UnixSocket{}, errUnixAnswer
			}
			s.Peer, s.HasPeer = binary.NativeEndian.Uint32(v), true
		case unixDiagUID:
			if len(v) != 4 || s.HasUID {
				return UnixSocket{}, errUnixAnswer
			}
			s.UID, s.HasUID = binary.NativeEndian.Uint32(v), true
		}
		// Attributes are padded to four bytes; the last one's padding may
		// be all that is left.
		next := (l + 3) &^ 3
		if next > len(a) {
			next = len(a)
		}
		a = a[next:]
	}
	return s, nil
}

// unixMineVerdict is the rule for the kernel's answer about blue's own end
// of a connection to a socket, whose inode is blue: the answer must be for
// that very socket (ownedReasonOtherSocket), connected (ownedReasonClosed),
// and name a peer (ownedReasonGone: no socket at the other end). A peer of
// inode 0 has not been accepted yet: wait. With peerPass the caller asks
// next about the peer, m.Peer (unixPeerVerdict). The reason given with
// peerWait is the one to refuse with if the wait ends. It is a pure
// function.
func unixMineVerdict(m UnixSocket, blue uint32) (peerAnswer, string) {
	switch {
	case m.Inode != blue:
		return peerRefuse, ownedReasonOtherSocket
	case m.State != TCPEstablished:
		return peerRefuse, ownedReasonClosed
	case !m.HasPeer:
		return peerRefuse, ownedReasonGone
	case m.Peer == 0:
		return peerWait, ownedReasonUnaccepted
	}
	return peerPass, ""
}

// unixPeerVerdict is the rule for the kernel's answer about the socket at
// the other end of blue's connection, asked by its inode asked, for a
// destination whose owner is owner: the answer must be for that socket and
// name blue's own end, blue, as its peer, so that a peer closed meanwhile
// whose inode was given to another socket never passes
// (ownedReasonOtherSocket); it must be connected (ownedReasonClosed); its
// owner must be given (ownedReasonUnasked: a kernel that does not say cannot
// be judged), and be the owner and not root (ownedReasonNotYours). It is a
// pure function.
func unixPeerVerdict(p UnixSocket, asked, blue, owner uint32) (peerAnswer, string) {
	switch {
	case p.Inode != asked || !p.HasPeer || p.Peer != blue:
		return peerRefuse, ownedReasonOtherSocket
	case p.State != TCPEstablished:
		return peerRefuse, ownedReasonClosed
	case !p.HasUID:
		return peerRefuse, ownedReasonUnasked
	case p.UID == 0 || p.UID != owner:
		return peerRefuse, ownedReasonNotYours
	}
	return peerPass, ""
}

// errPeerSlow: the kernel did not answer the question about a Unix socket
// within its limit. It answers by walking every Unix socket on the machine
// (unix_diag's exact lookup by inode, unix_lookup_by_ino, has no index), so
// an account that holds about a million idle ones makes a question take
// more than a tenth of a second. The walk is done as blue sends the
// question and cannot be cut short; the limit is then found passed when
// blue reads the answer.
var errPeerSlow = errors.New("blue: the kernel did not answer about the socket in time")

// kernelUnixPeer is Config.UnixPeerOf when none is given: it asks this
// machine's kernel about the Unix socket of inode ino, on a netlink socket
// of its own that it closes after the one question, within limit by now.
// The kernel's "no such socket" is errPeerGone; an answer not read within
// limit is errPeerSlow; any other error of the library is errPeerAsk; an
// answer of another kind or more than one message, and one that does not
// parse, are errors.
func kernelUnixPeer(now func() time.Time) func(ino uint32, limit time.Duration) (UnixSocket, error) {
	return func(ino uint32, limit time.Duration) (UnixSocket, error) {
		q, ok := unixQuestion(ino)
		if !ok {
			return UnixSocket{}, errPeerAsk
		}
		c, err := netlink.Dial(unix.NETLINK_SOCK_DIAG, nil)
		if err != nil {
			return UnixSocket{}, errPeerAsk
		}
		defer c.Close()
		if err := c.SetDeadline(now().Add(limit)); err != nil {
			return UnixSocket{}, errPeerAsk
		}
		msgs, err := c.Execute(netlink.Message{
			Header: netlink.Header{Type: sockDiagByFamily, Flags: netlink.Request},
			Data:   q,
		})
		switch {
		case errors.Is(err, unix.ENOENT):
			return UnixSocket{}, errPeerGone
		case errors.Is(err, os.ErrDeadlineExceeded):
			return UnixSocket{}, errPeerSlow
		case err != nil:
			return UnixSocket{}, errPeerAsk
		}
		if len(msgs) != 1 || msgs[0].Header.Type != sockDiagByFamily {
			return UnixSocket{}, errUnixAnswer
		}
		return parseUnixPeer(msgs[0].Data)
	}
}

// unixInode returns the inode of blue's own end of a connection to a Unix
// socket, from its descriptor (fstat), if it is one and the inode fits the
// kernel's 32-bit field of the question.
func unixInode(c net.Conn) (uint32, bool) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, false
	}
	sc, err := uc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var st unix.Stat_t
	var serr error
	if err := sc.Control(func(fd uintptr) { serr = unix.Fstat(int(fd), &st) }); err != nil || serr != nil {
		return 0, false
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Ino == 0 || st.Ino > math.MaxUint32 {
		return 0, false
	}
	return uint32(st.Ino), true
}
