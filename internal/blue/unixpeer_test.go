package blue

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
	"golang.org/x/sys/unix"
)

// unixAnswer is an answer of the kernel's form: struct unix_diag_msg for a
// stream socket of inode ino in state, then the attributes given as
// type and 32-bit value, in order, each padded to four bytes.
func unixAnswer(state uint8, ino uint32, attrs ...[2]uint32) []byte {
	b := make([]byte, unixAnswerLen)
	b[0] = unix.AF_UNIX
	b[1] = unix.SOCK_STREAM
	b[2] = state
	binary.NativeEndian.PutUint32(b[4:], ino)
	binary.NativeEndian.PutUint32(b[8:], 0x11)
	binary.NativeEndian.PutUint32(b[12:], 0x22)
	for _, a := range attrs {
		b = binary.NativeEndian.AppendUint16(b, 8)
		b = binary.NativeEndian.AppendUint16(b, uint16(a[0]))
		b = binary.NativeEndian.AppendUint32(b, a[1])
	}
	return b
}

func peerAttr(ino uint32) [2]uint32 { return [2]uint32{unixDiagPeer, ino} }
func uidAttr(uid uint32) [2]uint32  { return [2]uint32{unixDiagUID, uid} }

// Proves SPEC §6 ("Proposed for phase K"): blue asks for one Unix socket by
// its inode, any state, with its peer and its owner, and no cookie, in 24
// bytes; an inode of 0 is not asked about.
func TestUnixQuestion(t *testing.T) {
	b, ok := unixQuestion(4242)
	if !ok || len(b) != 24 {
		t.Fatalf("%v, %d bytes", ok, len(b))
	}
	want := make([]byte, 24)
	want[0] = unix.AF_UNIX
	binary.NativeEndian.PutUint32(want[4:], 0xffffffff)
	binary.NativeEndian.PutUint32(want[8:], 4242)
	binary.NativeEndian.PutUint32(want[12:], 1<<2|1<<6)
	binary.NativeEndian.PutUint32(want[16:], 0xffffffff)
	binary.NativeEndian.PutUint32(want[20:], 0xffffffff)
	if string(b) != string(want) {
		t.Fatalf("question\n%x\nwant\n%x", b, want)
	}
	if _, ok := unixQuestion(0); ok {
		t.Error("inode 0 asked about")
	}
}

// Proves SPEC §6 ("Proposed for phase K"): the kernel's answer about a Unix
// socket is read only in its form, struct unix_diag_msg of 16 bytes and
// attributes after it; the peer's inode and the owner's number are read
// where the kernel puts them; one cut short, too long, of another family,
// or with a malformed or repeated attribute of those asked for, is refused.
func TestParseUnixPeer(t *testing.T) {
	full := UnixSocket{Inode: 10, State: TCPEstablished, Peer: 11, HasPeer: true, UID: 1001, HasUID: true}
	odd := unixAnswer(TCPEstablished, 10, peerAttr(11))
	// An attribute of another type, of 5 bytes, padded to 8.
	odd = binary.NativeEndian.AppendUint16(odd, 5)
	odd = binary.NativeEndian.AppendUint16(odd, 99)
	odd = append(odd, 'x', 0, 0, 0)
	short := unixAnswer(TCPEstablished, 10, peerAttr(11))
	binary.NativeEndian.PutUint16(short[16:], 6) // the peer's value cut to 2 bytes
	long := unixAnswer(TCPEstablished, 10)
	long = binary.NativeEndian.AppendUint16(long, 12) // longer than what is left
	long = binary.NativeEndian.AppendUint16(long, unixDiagPeer)
	long = binary.NativeEndian.AppendUint32(long, 11)
	tiny := unixAnswer(TCPEstablished, 10)
	tiny = binary.NativeEndian.AppendUint16(tiny, 2) // a length shorter than the head
	tiny = binary.NativeEndian.AppendUint16(tiny, unixDiagPeer)
	another := unixAnswer(TCPEstablished, 10, peerAttr(11))
	another[0] = unix.AF_INET
	for _, tc := range []struct {
		what string
		b    []byte
		want UnixSocket
		err  error
	}{
		// Proves SPEC §6 ("Proposed for phase K"): an accepted socket's answer is read whole, the peer and the owner.
		{"whole", unixAnswer(TCPEstablished, 10, peerAttr(11), uidAttr(1001)), full, nil},
		{"attributes in the other order", unixAnswer(TCPEstablished, 10, uidAttr(1001), peerAttr(11)), full, nil},
		// Proves SPEC §6 ("Proposed for phase K"): before the service accepts, the peer's inode is 0.
		{"unaccepted", unixAnswer(TCPEstablished, 10, peerAttr(0), uidAttr(1001)),
			UnixSocket{Inode: 10, State: TCPEstablished, HasPeer: true, UID: 1001, HasUID: true}, nil},
		// Proves SPEC §6 ("Proposed for phase K"): an attribute not given is not taken as given.
		{"no attributes", unixAnswer(TCPEstablished, 10), UnixSocket{Inode: 10, State: TCPEstablished}, nil},
		// Proves SPEC §6 ("Proposed for phase K"): attributes of other types are passed over, padding included.
		{"another attribute", odd, UnixSocket{Inode: 10, State: TCPEstablished, Peer: 11, HasPeer: true}, nil},
		// Proves SPEC §6 ("Proposed for phase K"): an answer cut short does not parse.
		{"empty", nil, UnixSocket{}, errUnixAnswer},
		{"truncated", unixAnswer(TCPEstablished, 10)[:15], UnixSocket{}, errUnixAnswer},
		{"half an attribute head", append(unixAnswer(TCPEstablished, 10), 8, 0), UnixSocket{}, errUnixAnswer},
		// Proves SPEC §6 ("Proposed for phase K"): an answer longer than any the kernel sends does not parse.
		{"too long", append(unixAnswer(TCPEstablished, 10), make([]byte, maxUnixAnswer)...), UnixSocket{}, errUnixAnswer},
		// Proves SPEC §6 ("Proposed for phase K"): an answer of another family does not parse.
		{"another family", another, UnixSocket{}, errUnixAnswer},
		// Proves SPEC §6 ("Proposed for phase K"): an attribute that does not fit, or is shorter than its own head, does not parse.
		{"attribute past the end", long, UnixSocket{}, errUnixAnswer},
		{"attribute shorter than its head", tiny, UnixSocket{}, errUnixAnswer},
		// Proves SPEC §6 ("Proposed for phase K"): a peer or owner of another size than 4 bytes does not parse.
		{"peer of 2 bytes", short, UnixSocket{}, errUnixAnswer},
		// Proves SPEC §6 ("Proposed for phase K"): a peer or an owner given twice does not parse.
		{"two peers", unixAnswer(TCPEstablished, 10, peerAttr(11), peerAttr(12)), UnixSocket{}, errUnixAnswer},
		{"two owners", unixAnswer(TCPEstablished, 10, uidAttr(1001), uidAttr(0)), UnixSocket{}, errUnixAnswer},
	} {
		got, err := parseUnixPeer(tc.b)
		if !errors.Is(err, tc.err) || got != tc.want {
			t.Errorf("%s: %+v, %v; want %+v, %v", tc.what, got, err, tc.want, tc.err)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [standing rule 2, input from
// another machine is hostile; here the kernel's answer, which blue reads as
// bytes] any bytes parse or are refused, never more than the form allows,
// and an error holds nothing of them.
func FuzzParseUnixPeer(f *testing.F) {
	f.Add(unixAnswer(TCPEstablished, 10, peerAttr(11), uidAttr(1001)))
	f.Add(unixAnswer(TCPEstablished, 10, peerAttr(0)))
	f.Add(append(unixAnswer(TCPEstablished, 10), 5, 0, 99, 0, 'x'))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := parseUnixPeer(b)
		if err != nil {
			if err != errUnixAnswer || s != (UnixSocket{}) {
				t.Fatalf("%v, %+v", err, s)
			}
			return
		}
		if len(b) < unixAnswerLen || len(b) > maxUnixAnswer || b[0] != unix.AF_UNIX {
			t.Fatalf("accepted %d bytes as %+v", len(b), s)
		}
		if s.Inode != binary.NativeEndian.Uint32(b[4:]) || s.State != b[2] {
			t.Fatalf("read %+v from the wrong place", s)
		}
		if !s.HasPeer && s.Peer != 0 || !s.HasUID && s.UID != 0 {
			t.Fatalf("a value without its attribute: %+v", s)
		}
	})
}

// Proves SPEC §6 ("Proposed for phase K"): the rule for the kernel's
// answers about a connection to a socket. Blue's own end must be the one
// asked about, connected, with a peer; a peer of inode 0 is waited for. The
// peer must be the one asked about, name blue's end as its peer (a peer
// closed and its inode reused never passes), be connected, have an owner
// given, and that owner must be the name's account, root never.
func TestUnixVerdicts(t *testing.T) {
	const blue, svc, owner = 100, 200, 1001
	for _, tc := range []struct {
		what string
		m    UnixSocket
		ans  peerAnswer
		why  string
	}{
		// Proves SPEC §6 ("Proposed for phase K"): blue's end with an accepted peer goes on to the peer.
		{"accepted", UnixSocket{Inode: blue, State: TCPEstablished, Peer: svc, HasPeer: true}, peerPass, ""},
		// Proves SPEC §6 ("Proposed for phase K"): a peer of inode 0 is not accepted yet: wait.
		{"not accepted yet", UnixSocket{Inode: blue, State: TCPEstablished, Peer: 0, HasPeer: true}, peerWait, ownedReasonUnaccepted},
		// Proves SPEC §6 ("Proposed for phase K"): an answer for another socket than blue's end refuses.
		{"another socket", UnixSocket{Inode: blue + 1, State: TCPEstablished, Peer: svc, HasPeer: true}, peerRefuse, ownedReasonOtherSocket},
		// Proves SPEC §6 ("Proposed for phase K"): blue's end not connected refuses.
		{"not connected", UnixSocket{Inode: blue, State: TCPClose, Peer: svc, HasPeer: true}, peerRefuse, ownedReasonClosed},
		// Proves SPEC §6 ("Proposed for phase K"): blue's end with no peer given refuses.
		{"no peer", UnixSocket{Inode: blue, State: TCPEstablished}, peerRefuse, ownedReasonGone},
	} {
		if ans, why := unixMineVerdict(tc.m, blue); ans != tc.ans || why != tc.why {
			t.Errorf("mine, %s: %v %q; want %v %q", tc.what, ans, why, tc.ans, tc.why)
		}
	}
	good := UnixSocket{Inode: svc, State: TCPEstablished, Peer: blue, HasPeer: true, UID: owner, HasUID: true}
	with := func(f func(*UnixSocket)) UnixSocket { s := good; f(&s); return s }
	for _, tc := range []struct {
		what string
		p    UnixSocket
		ans  peerAnswer
		why  string
	}{
		// Proves SPEC §6 ("Proposed for phase K"): accepted by a process of the name's account passes.
		{"the owner's", good, peerPass, ""},
		// Proves SPEC §6 ("Proposed for phase K"): accepted by another account refuses.
		{"another account's", with(func(s *UnixSocket) { s.UID = 1002 }), peerRefuse, ownedReasonNotYours},
		// Proves SPEC §6 ("Proposed for phase K"): accepted by root never passes.
		{"root's", with(func(s *UnixSocket) { s.UID = 0 }), peerRefuse, ownedReasonNotYours},
		// Proves SPEC §6 ("Proposed for phase K"): an answer for another socket than the peer asked about refuses.
		{"another socket", with(func(s *UnixSocket) { s.Inode = svc + 1 }), peerRefuse, ownedReasonOtherSocket},
		// Proves SPEC §6 ("Proposed for phase K"): a peer whose own peer is not blue's end (its inode reused) refuses.
		{"peer of another", with(func(s *UnixSocket) { s.Peer = blue + 1 }), peerRefuse, ownedReasonOtherSocket},
		{"peer of none", with(func(s *UnixSocket) { s.Peer, s.HasPeer = 0, false }), peerRefuse, ownedReasonOtherSocket},
		// Proves SPEC §6 ("Proposed for phase K"): a peer not connected refuses.
		{"listener", with(func(s *UnixSocket) { s.State = TCPListen }), peerRefuse, ownedReasonClosed},
		// Proves SPEC §6 ("Proposed for phase K"): [standing rule 8] an owner the kernel does not give cannot be judged, and refuses.
		{"no owner given", with(func(s *UnixSocket) { s.UID, s.HasUID = 0, false }), peerRefuse, ownedReasonUnasked},
	} {
		if ans, why := unixPeerVerdict(tc.p, svc, blue, owner); ans != tc.ans || why != tc.why {
			t.Errorf("peer, %s: %v %q; want %v %q", tc.what, ans, why, tc.ans, tc.why)
		}
	}
}

// askUnix is kernelUnixPeer, skipping the test if this machine's kernel
// cannot be asked at all.
func askUnix(t *testing.T, ino uint32) (UnixSocket, error) {
	t.Helper()
	s, err := kernelUnixPeer(time.Now)(ino, peerAskLimit)
	if errors.Is(err, errPeerAsk) {
		t.Skipf("the kernel cannot be asked here: %v", err)
	}
	return s, err
}

// Proves SPEC §6 ("Proposed for phase K"), against the kernel of this
// machine, without privileges: blue's end of a connection to a socket that
// is not accepted yet shows a peer of inode 0; once accepted, its peer's
// inode, and the peer shows blue's end as its own peer and this account as
// its owner; a socket that does not exist is "no such socket".
func TestKernelUnixPeerOnThisKernel(t *testing.T) {
	me := uint32(os.Getuid())
	path := filepath.Join(t.TempDir(), "s.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	mine, ok := unixInode(c)
	if !ok {
		t.Fatal("blue's end has no inode")
	}
	before, err := askUnix(t, mine)
	t.Logf("before accept: %+v %v", before, err)
	if err != nil || before.Inode != mine || before.State != TCPEstablished || !before.HasPeer || before.Peer != 0 {
		t.Fatalf("before accept: %+v, %v; want blue's end, connected, a peer of inode 0", before, err)
	}
	if ans, _ := unixMineVerdict(before, mine); ans != peerWait {
		t.Errorf("before accept: %v; want to wait", ans)
	}
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	after, err := askUnix(t, mine)
	t.Logf("after accept: %+v %v", after, err)
	if err != nil || after.Peer == 0 {
		t.Fatalf("after accept: %+v, %v; want a peer", after, err)
	}
	if ans, _ := unixMineVerdict(after, mine); ans != peerPass {
		t.Errorf("after accept: %v; want to go on", ans)
	}
	peer, err := askUnix(t, after.Peer)
	t.Logf("the peer: %+v %v", peer, err)
	if err != nil || peer.Inode != after.Peer || peer.Peer != mine || !peer.HasUID || peer.UID != me {
		t.Fatalf("the peer: %+v, %v; want blue's end as its peer and uid %d", peer, err, me)
	}
	if ans, why := unixPeerVerdict(peer, after.Peer, mine, me); ans != peerPass {
		t.Errorf("the peer: %v %q; want it to pass for its owner", ans, why)
	}
	if ans, _ := unixPeerVerdict(peer, after.Peer, mine, me+1); ans != peerRefuse {
		t.Errorf("the peer passed for another account")
	}

	// Once the service has closed its end, blue's end no longer shows an
	// accepted peer: it does not pass.
	s.Close()
	testutil.Eventually(t, within, "the service's end seen closed", func() bool {
		now, err := askUnix(t, mine)
		ans, _ := unixMineVerdict(now, mine)
		if err == nil && ans == peerPass {
			p, err := askUnix(t, now.Peer)
			if err == nil {
				ans, _ = unixPeerVerdict(p, now.Peer, mine, me)
			} else {
				ans = peerRefuse
			}
		}
		return err != nil || ans != peerPass
	})

	// Proves SPEC §6 ("Proposed for phase K"): a socket that does not exist is no such socket.
	if _, err := askUnix(t, 0xfffffff0); !errors.Is(err, errPeerGone) {
		t.Errorf("an inode of no socket: %v; want errPeerGone", err)
	}
}

// Proves SPEC §6 ("Proposed for phase K"): the inode of blue's end comes
// from its own descriptor, and only a Unix connection has one to ask about.
func TestUnixInode(t *testing.T) {
	a, b, err := tcpPair()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	defer b.Close()
	if _, ok := unixInode(a); ok {
		t.Error("a TCP connection taken for a Unix one")
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fds[0]), "pair")
	defer f.Close()
	unix.Close(fds[1])
	c, err := net.FileConn(f)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fds[0], &st); err != nil {
		t.Fatal(err)
	}
	if ino, ok := unixInode(c); !ok || ino == 0 || uint64(ino) != st.Ino {
		t.Errorf("a Unix connection's inode: %d, %v; want %d", ino, ok, st.Ino)
	}
}
