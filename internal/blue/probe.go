package blue

import (
	"errors"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// The start-up self-test ("Proposed for phase P", D-14, as measured on a
// real machine in stage iii): one UDP datagram of one byte to each of two
// documentation addresses that no unit ever allows, on the discard port. A
// unit with IPAddressDeny= refuses each send at once with EPERM; a host that
// does not enforce it sends them (and the network drops them). A TCP connect
// cannot tell the two apart: a denied SYN is dropped, not refused. The
// addresses are 192.0.2.1 (TEST-NET-1) and 2001:db8::1, port 9.
func probeTargets() (v4, v6 netip.AddrPort) {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, 1}), 9),
		netip.AddrPortFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}), 9)
}

// ErrUnconfined is Run's refusal to start on a host whose unit does not
// confine the network, for a machine set up without --allow-unconfined
// (D-14). Nothing was started: no tunnel, no certificate, no report.
var ErrUnconfined = errors.New("blue: the unit does not confine the network; nothing was started; only a machine set up with --allow-unconfined runs on such a host")

// networkConfined is the rule of the self-test (D-14): from what the two
// sends returned, whether the unit confines the network. It does when the
// IPv4 send was refused with EPERM, and the IPv6 one with EPERM, or failed
// because the host has no IPv6 at all: no route (ENETUNREACH, which such a
// host answers for every IPv6 destination, confined or not) or no IPv6 in
// the kernel (EAFNOSUPPORT). Anything else, a send that succeeded above
// all, means it does not: a filter that is not shown to work is not taken
// for one that does.
func networkConfined(v4, v6 error) bool {
	if !errors.Is(v4, syscall.EPERM) {
		return false
	}
	return errors.Is(v6, syscall.EPERM) || errors.Is(v6, syscall.ENETUNREACH) || errors.Is(v6, syscall.EAFNOSUPPORT)
}

// probeNetwork runs the self-test with send, the system's (sendProbe) or a
// test's, and returns whether the unit confines the network.
func probeNetwork(send func(netip.AddrPort) error) bool {
	if send == nil {
		send = sendProbe
	}
	v4, v6 := probeTargets()
	return networkConfined(send(v4), send(v6))
}

// sendProbe sends one datagram of one byte to dst from a new UDP socket,
// which it closes again, and returns the send's error. Nothing is bound and
// nothing is read: the socket exists only for the one send.
func sendProbe(dst netip.AddrPort) error {
	family := unix.AF_INET6
	var sa unix.Sockaddr = &unix.SockaddrInet6{Port: int(dst.Port()), Addr: dst.Addr().As16()}
	if dst.Addr().Is4() {
		family = unix.AF_INET
		sa = &unix.SockaddrInet4{Port: int(dst.Port()), Addr: dst.Addr().As4()}
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Sendto(fd, []byte{0}, 0, sa)
}
