package blue

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
	"golang.org/x/sys/unix"
)

// answerBytes is an answer of the kernel's form: struct inet_diag_msg for
// family, with src as the socket's own end and dst as the end it is
// connected to, then extra bytes of attributes.
func answerBytes(family uint8, state uint8, src, dst netip.AddrPort, uid, inode uint32, extra int) []byte {
	b := make([]byte, peerAnswerLen+extra)
	b[0] = family
	b[1] = state
	id := b[4:52]
	binary.BigEndian.PutUint16(id[0:], src.Port())
	binary.BigEndian.PutUint16(id[2:], dst.Port())
	if family == unix.AF_INET6 {
		s, d := netip.AddrFrom16(src.Addr().As16()), netip.AddrFrom16(dst.Addr().As16())
		sb, db := s.As16(), d.As16()
		copy(id[4:], sb[:])
		copy(id[20:], db[:])
	} else {
		sb, db := src.Addr().As4(), dst.Addr().As4()
		copy(id[4:], sb[:])
		copy(id[20:], db[:])
	}
	binary.NativeEndian.PutUint32(b[64:], uid)
	binary.NativeEndian.PutUint32(b[68:], inode)
	return b
}

var (
	testBlueEnd    = netip.MustParseAddrPort("127.0.0.1:41000")
	testServiceEnd = netip.MustParseAddrPort("127.0.0.1:8080")
)

// Proves SPEC §8 ("Proposed: the owner is checked at every connection"):
// blue asks for the one socket whose own end is the service's end of its
// connection and whose other end is blue's, IPv4 TCP in any state, with no
// extensions, no interface and no cookie, in 56 bytes; an end that is not
// IPv4 is not asked about.
func TestPeerQuestion(t *testing.T) {
	b, ok := peerQuestion(testBlueEnd, testServiceEnd)
	if !ok || len(b) != 56 {
		t.Fatalf("%v, %d bytes", ok, len(b))
	}
	want := make([]byte, 56)
	want[0], want[1] = unix.AF_INET, unix.IPPROTO_TCP
	binary.NativeEndian.PutUint32(want[4:], 0xffffffff)
	binary.BigEndian.PutUint16(want[8:], 8080)
	binary.BigEndian.PutUint16(want[10:], 41000)
	copy(want[12:], []byte{127, 0, 0, 1})
	copy(want[28:], []byte{127, 0, 0, 1})
	binary.NativeEndian.PutUint32(want[48:], 0xffffffff)
	binary.NativeEndian.PutUint32(want[52:], 0xffffffff)
	if string(b) != string(want) {
		t.Fatalf("question\n%x\nwant\n%x", b, want)
	}
	mapped := netip.AddrPortFrom(netip.MustParseAddr("::ffff:127.0.0.1"), 41000)
	if b2, ok := peerQuestion(mapped, testServiceEnd); !ok || string(b2) != string(want) {
		t.Errorf("an address mapped into IPv6 is not asked as IPv4")
	}
	for _, tc := range []struct{ local, remote netip.AddrPort }{
		{netip.MustParseAddrPort("[::1]:41000"), testServiceEnd},
		{testBlueEnd, netip.MustParseAddrPort("[::1]:8080")},
		{netip.AddrPort{}, testServiceEnd},
		{netip.MustParseAddrPort("127.0.0.1:0"), testServiceEnd},
		{testBlueEnd, netip.MustParseAddrPort("127.0.0.1:0")},
	} {
		if _, ok := peerQuestion(tc.local, tc.remote); ok {
			t.Errorf("%v -> %v asked", tc.local, tc.remote)
		}
	}
}

// Proves SPEC §8 ("Proposed: the owner is checked at every connection"):
// the kernel's answer is read only in its form, struct inet_diag_msg of 72
// bytes and attributes after it, of an IPv4 or IPv6 socket; one cut short,
// too long or of another family is refused, and every field the rule reads
// is read where the kernel puts it.
func TestParsePeer(t *testing.T) {
	estab := Peer{State: TCPEstablished, UID: 1001, Inode: 4242, Src: testServiceEnd, Dst: testBlueEnd}
	listen := Peer{State: TCPListen, UID: 1001, Inode: 99, Src: testServiceEnd, Dst: netip.MustParseAddrPort("0.0.0.0:0")}
	for _, tc := range []struct {
		what string
		b    []byte
		want Peer
		err  error
	}{
		// Proves SPEC §8: an established, accepted socket is read whole.
		{"established", answerBytes(unix.AF_INET, TCPEstablished, testServiceEnd, testBlueEnd, 1001, 4242, 0), estab, nil},
		// Proves SPEC §8: attributes after the 72 bytes are not read.
		{"with attributes", answerBytes(unix.AF_INET, TCPEstablished, testServiceEnd, testBlueEnd, 1001, 4242, 24), estab, nil},
		// Proves SPEC §8: the listener the kernel answers with when no connection matches is read with its own ends.
		{"the listener instead", answerBytes(unix.AF_INET, TCPListen, testServiceEnd, netip.MustParseAddrPort("0.0.0.0:0"), 1001, 99, 0), listen, nil},
		// Proves SPEC §8: a socket of a listener on [::] answers as IPv6, its addresses mapped; they are read as IPv4.
		{"dual stack", answerBytes(unix.AF_INET6, TCPEstablished, testServiceEnd, testBlueEnd, 1001, 4242, 8), estab, nil},
		// Proves SPEC §8: not accepted yet shows an inode of 0.
		{"unaccepted", answerBytes(unix.AF_INET, TCPEstablished, testServiceEnd, testBlueEnd, 0, 0, 0),
			Peer{State: TCPEstablished, Src: testServiceEnd, Dst: testBlueEnd}, nil},
		{"each state: FIN_WAIT2", answerBytes(unix.AF_INET, TCPFinWait2, testServiceEnd, testBlueEnd, 0, 0, 0),
			Peer{State: TCPFinWait2, Src: testServiceEnd, Dst: testBlueEnd}, nil},
		{"each state: SYN_RECV", answerBytes(unix.AF_INET, TCPSynRecv, testServiceEnd, testBlueEnd, 1001, 0, 0),
			Peer{State: TCPSynRecv, UID: 1001, Src: testServiceEnd, Dst: testBlueEnd}, nil},
		// Proves SPEC §8: an answer cut short does not parse.
		{"empty", nil, Peer{}, errPeerAnswer},
		{"truncated", answerBytes(unix.AF_INET, TCPEstablished, testServiceEnd, testBlueEnd, 1001, 4242, 0)[:71], Peer{}, errPeerAnswer},
		{"header only", make([]byte, 16), Peer{}, errPeerAnswer},
		// Proves SPEC §8: an answer longer than any the kernel sends does not parse.
		{"too long", answerBytes(unix.AF_INET, TCPEstablished, testServiceEnd, testBlueEnd, 1001, 4242, maxPeerAnswer), Peer{}, errPeerAnswer},
		// Proves SPEC §8: an answer of another family does not parse.
		{"another family", answerBytes(unix.AF_UNIX, TCPEstablished, testServiceEnd, testBlueEnd, 1001, 4242, 0), Peer{}, errPeerAnswer},
	} {
		got, err := parsePeer(tc.b)
		if !errors.Is(err, tc.err) || got != tc.want {
			t.Errorf("%s: %+v, %v; want %+v, %v", tc.what, got, err, tc.want, tc.err)
		}
	}
}

// Proves SPEC §8 (standing rule 2, input from another machine is hostile;
// here the kernel's answer, which blue reads as bytes): any bytes parse or
// are refused, never more than the form allows, and an error holds nothing
// of them.
func FuzzParsePeer(f *testing.F) {
	f.Add(answerBytes(unix.AF_INET, TCPEstablished, testServiceEnd, testBlueEnd, 1001, 4242, 0))
	f.Add(answerBytes(unix.AF_INET6, TCPListen, testServiceEnd, testBlueEnd, 0, 1, 8))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := parsePeer(b)
		if err != nil {
			if err != errPeerAnswer || p != (Peer{}) {
				t.Fatalf("%v, %+v", err, p)
			}
			if len(b) >= peerAnswerLen && len(b) <= maxPeerAnswer && (b[0] == unix.AF_INET || b[0] == unix.AF_INET6) {
				t.Fatalf("refused an answer in form")
			}
			return
		}
		if len(b) < peerAnswerLen || len(b) > maxPeerAnswer || !p.Src.Addr().Is4() && !p.Src.Addr().Is6() {
			t.Fatalf("accepted %d bytes as %+v", len(b), p)
		}
		if p.Src.Addr().Is4In6() || p.Dst.Addr().Is4In6() {
			t.Fatalf("a mapped address kept mapped: %+v", p)
		}
	})
}

// askKernel is kernelPeer for blue's end of c, skipping the test if this
// machine's kernel cannot be asked at all.
func askKernel(t *testing.T, c net.Conn) (Peer, error) {
	t.Helper()
	local := c.LocalAddr().(*net.TCPAddr).AddrPort()
	remote := c.RemoteAddr().(*net.TCPAddr).AddrPort()
	p, err := kernelPeer(time.Now)(local, remote)
	if errors.Is(err, errPeerAsk) {
		t.Skipf("the kernel cannot be asked here: %v", err)
	}
	return p, err
}

// Proves SPEC §8 ("Proposed: the owner is checked at every connection"),
// against the kernel of this machine, without privileges: a connection a
// listener of this account has accepted shows this account and an inode;
// one waiting to be accepted shows no inode; one the service has closed is
// not established; a question about a connection that does not exist is
// answered with the port's listener, whose ends are not those asked for.
func TestKernelPeerOnThisKernel(t *testing.T) {
	me := uint32(os.Getuid())
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	local := c.LocalAddr().(*net.TCPAddr).AddrPort()
	remote := c.RemoteAddr().(*net.TCPAddr).AddrPort()

	before, err := askKernel(t, c)
	t.Logf("before accept: %+v %v", before, err)
	if err != nil || before.State != TCPEstablished || before.Inode != 0 || before.Src != remote || before.Dst != local {
		t.Errorf("before accept: %+v, %v; want established, no inode, the ends asked for", before, err)
	}
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	after, err := askKernel(t, c)
	t.Logf("after accept: %+v %v", after, err)
	if err != nil || after.State != TCPEstablished || after.Inode == 0 || after.UID != me || after.Src != remote || after.Dst != local {
		t.Errorf("after accept: %+v, %v; want established, an inode, uid %d", after, err, me)
	}
	s.Close()
	var closed Peer
	testutil.Eventually(t, within, "the service's end seen closed", func() bool {
		closed, err = askKernel(t, c)
		return err == nil && closed.State != TCPEstablished
	})
	t.Logf("closed by the service: %+v", closed)
	if closed.Inode != 0 && closed.State == TCPEstablished {
		t.Errorf("closed: %+v", closed)
	}

	// A connection that does not exist: blue's port is one nobody uses.
	unused := netip.AddrPortFrom(local.Addr(), 1)
	other, err := kernelPeer(time.Now)(unused, remote)
	t.Logf("no such connection: %+v %v", other, err)
	if err == nil && other.Src == remote && other.Dst == unused {
		t.Errorf("an answer for a connection that does not exist: %+v", other)
	}
	if err == nil && other.State != TCPListen {
		t.Errorf("no such connection: %+v; want the listener", other)
	}
}

// Proves SPEC §8 ("Proposed: the owner is checked at every connection"),
// against the kernel of this machine: a connection to 127.0.0.1 taken by a
// listener on [::] for both families is found by the IPv4 question, and
// read with its IPv4 ends.
func TestKernelPeerDualStack(t *testing.T) {
	ln, err := net.Listen("tcp", "[::]:0")
	if err != nil {
		t.Skipf("no IPv6 listener here: %v", err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Skipf("the listener on [::] does not take IPv4 here: %v", err)
	}
	defer c.Close()
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p, err := askKernel(t, c)
	t.Logf("dual stack: %+v %v", p, err)
	if err != nil || p.State != TCPEstablished || p.Inode == 0 || p.UID != uint32(os.Getuid()) ||
		p.Src != c.RemoteAddr().(*net.TCPAddr).AddrPort() || p.Dst != c.LocalAddr().(*net.TCPAddr).AddrPort() {
		t.Errorf("dual stack: %+v, %v", p, err)
	}
}

// BenchmarkKernelPeer is the cost of one question to this machine's kernel,
// as blue asks it for each connection to a port with an owner.
func BenchmarkKernelPeer(b *testing.B) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	s, err := ln.Accept()
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	ask := kernelPeer(time.Now)
	local := c.LocalAddr().(*net.TCPAddr).AddrPort()
	remote := c.RemoteAddr().(*net.TCPAddr).AddrPort()
	for b.Loop() {
		if _, err := ask(local, remote); err != nil {
			b.Fatal(err)
		}
	}
}
