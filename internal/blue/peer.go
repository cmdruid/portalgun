package blue

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// The kernel's question about one connection (SPEC §8, "Proposed: the owner
// is checked at every connection"): blue asks the kernel, by netlink
// (NETLINK_SOCK_DIAG, SOCK_DIAG_BY_FAMILY, an exact lookup and never a
// dump), for the one socket at the other end of a connection of its own,
// named by that connection's two addresses and two ports. The socket and
// its errors are the library's (github.com/mdlayher/netlink: the sequence
// and the sender of an answer are checked there); blue's own part is the
// question's 56 bytes (peerQuestion) and the answer's first 72
// (parsePeer), both pure functions.

// Peer is what the kernel says of the socket at the other end of one of
// blue's connections: its state (the kernel's numbering, TCPEstablished and
// the others), the number of the account that owns it, its inode (0 while
// no process holds it: not accepted yet), and its own two ends as the kernel
// names them, Src its own address and port (the service's end) and Dst the
// address and port of the end it is connected to (blue's).
type Peer struct {
	State uint8
	UID   uint32
	Inode uint32
	Src   netip.AddrPort
	Dst   netip.AddrPort
}

// The states of a TCP socket, in the kernel's numbering.
const (
	TCPEstablished uint8 = 1
	TCPSynSent     uint8 = 2
	TCPSynRecv     uint8 = 3
	TCPFinWait1    uint8 = 4
	TCPFinWait2    uint8 = 5
	TCPTimeWait    uint8 = 6
	TCPClose       uint8 = 7
	TCPCloseWait   uint8 = 8
	TCPLastAck     uint8 = 9
	TCPListen      uint8 = 10
	TCPClosing     uint8 = 11
)

// The question's and the answer's forms (linux/inet_diag.h).
const (
	// sockDiagByFamily is the netlink message type of the question and of
	// its answer.
	sockDiagByFamily = 20
	// peerQuestionLen is the size of struct inet_diag_req_v2.
	peerQuestionLen = 56
	// peerAnswerLen is the size of struct inet_diag_msg, which begins the
	// answer; attributes may follow it, and are not read.
	peerAnswerLen = 72
	// maxPeerAnswer is the most an answer may hold, attributes included;
	// the kernel sends some tens of bytes of them.
	maxPeerAnswer = 1024
	// peerAllStates asks for a socket in any state, so that a connection
	// the service has closed is seen as closed rather than not at all.
	peerAllStates = 0xffffffff
	// peerNoCookie is INET_DIAG_NOCOOKIE: the socket is found by its ends.
	peerNoCookie = 0xffffffff
	// peerAskLimit is how long one question may take, by the machine's
	// clock (a socket's deadline is on it). The kernel answers in about a
	// millionth of a second.
	peerAskLimit = 100 * time.Millisecond
)

// The errors of a question; their texts are fixed and hold nothing of an
// answer.
var (
	// errPeerAsk: the question cannot be put (an end that is not an IPv4
	// address on loopback's form, or no netlink socket).
	errPeerAsk = errors.New("blue: the kernel cannot be asked about the connection")
	// errPeerAnswer: the answer is not one blue reads: cut short, too long,
	// of another kind, or more than one.
	errPeerAnswer = errors.New("blue: the kernel's answer about the connection does not parse")
	// errPeerGone: the kernel knows no socket by those ends, and no
	// listener of the port either.
	errPeerGone = errors.New("blue: the kernel knows no socket at the other end of the connection")
)

// peerQuestion is the question about the socket at the other end of blue's
// connection from local (blue's end) to remote (the service's): struct
// inet_diag_req_v2 for an IPv4 TCP socket in any state, with no extensions,
// whose source is remote and whose destination is local, ports in network
// order, no interface and no cookie. Both ends must be IPv4 (an address
// mapped into IPv6 is read as IPv4). It is a pure function.
func peerQuestion(local, remote netip.AddrPort) ([]byte, bool) {
	la, ra := local.Addr().Unmap(), remote.Addr().Unmap()
	if !la.Is4() || !ra.Is4() || local.Port() == 0 || remote.Port() == 0 {
		return nil, false
	}
	b := make([]byte, peerQuestionLen)
	b[0] = unix.AF_INET
	b[1] = unix.IPPROTO_TCP
	b[2] = 0 // idiag_ext
	binary.NativeEndian.PutUint32(b[4:], peerAllStates)
	id := b[8:]
	binary.BigEndian.PutUint16(id[0:], remote.Port())
	binary.BigEndian.PutUint16(id[2:], local.Port())
	src, dst := ra.As4(), la.As4()
	copy(id[4:], src[:])
	copy(id[20:], dst[:])
	binary.NativeEndian.PutUint32(id[36:], 0) // idiag_if
	binary.NativeEndian.PutUint32(id[40:], peerNoCookie)
	binary.NativeEndian.PutUint32(id[44:], peerNoCookie)
	return b, true
}

// parsePeer reads the kernel's answer, the data of one SOCK_DIAG_BY_FAMILY
// message: struct inet_diag_msg, 72 bytes, then attributes that are not
// read. It must be at least 72 bytes and at most maxPeerAnswer, of the
// family AF_INET (the addresses in the first four bytes of each field) or
// AF_INET6 (all sixteen; a socket listening on [::] for both families
// answers so, with IPv4 addresses mapped into IPv6). The ends are returned
// as the kernel gives them, an address mapped into IPv6 read as IPv4; the
// state, the owner's number and the inode as they are. Nothing else is
// judged here (peerVerdict). It is a pure function.
func parsePeer(b []byte) (Peer, error) {
	if len(b) < peerAnswerLen || len(b) > maxPeerAnswer {
		return Peer{}, errPeerAnswer
	}
	var src, dst netip.Addr
	id := b[4:52]
	switch b[0] {
	case unix.AF_INET:
		src = netip.AddrFrom4([4]byte(id[4:8]))
		dst = netip.AddrFrom4([4]byte(id[20:24]))
	case unix.AF_INET6:
		src = netip.AddrFrom16([16]byte(id[4:20])).Unmap()
		dst = netip.AddrFrom16([16]byte(id[20:36])).Unmap()
	default:
		return Peer{}, errPeerAnswer
	}
	return Peer{
		State: b[1],
		UID:   binary.NativeEndian.Uint32(b[64:]),
		Inode: binary.NativeEndian.Uint32(b[68:]),
		Src:   netip.AddrPortFrom(src, binary.BigEndian.Uint16(id[0:])),
		Dst:   netip.AddrPortFrom(dst, binary.BigEndian.Uint16(id[2:])),
	}, nil
}

// kernelPeer is Config.PeerOf when none is given: it asks this machine's
// kernel, on a netlink socket of its own that it closes after the one
// question (nothing is shared between questions), within peerAskLimit by
// now. The kernel's "no such socket" is errPeerGone; any other error of
// the library is errPeerAsk; an answer of another kind or more than one
// message, and an answer that does not parse are errors.
func kernelPeer(now func() time.Time) func(local, remote netip.AddrPort) (Peer, error) {
	return func(local, remote netip.AddrPort) (Peer, error) {
		q, ok := peerQuestion(local, remote)
		if !ok {
			return Peer{}, errPeerAsk
		}
		c, err := netlink.Dial(unix.NETLINK_SOCK_DIAG, nil)
		if err != nil {
			return Peer{}, errPeerAsk
		}
		defer c.Close()
		if err := c.SetDeadline(now().Add(peerAskLimit)); err != nil {
			return Peer{}, errPeerAsk
		}
		msgs, err := c.Execute(netlink.Message{
			Header: netlink.Header{Type: sockDiagByFamily, Flags: netlink.Request},
			Data:   q,
		})
		switch {
		case errors.Is(err, unix.ENOENT):
			return Peer{}, errPeerGone
		case err != nil:
			return Peer{}, errPeerAsk
		}
		if len(msgs) != 1 || msgs[0].Header.Type != sockDiagByFamily {
			return Peer{}, errPeerAnswer
		}
		return parsePeer(msgs[0].Data)
	}
}
