package blue

import (
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// Socket is a TCP socket listening on the machine: its local address and
// port, and the number of the account that owns it.
type Socket struct {
	Addr netip.Addr
	Port int
	UID  uint32
}

// The kernel's tables of TCP sockets (SPEC §6, "Before phase B is built",
// Tested: blue can read them under its unit's confinement).
const (
	tcp4Table     = "/proc/net/tcp"
	tcp6Table     = "/proc/net/tcp6"
	maxTableBytes = 16 << 20
	// tcpListen is the state of a listening socket in the tables.
	tcpListen = "0A"
)

// errSocketTable is a table of sockets that could not be read, or holds a
// row that does not parse. It holds nothing of the table.
var errSocketTable = errors.New("blue: the machine's table of sockets cannot be read")

// parseSocketTable reads one of the kernel's tables of TCP sockets
// (/proc/net/tcp, or /proc/net/tcp6 if v6) and returns its listening
// sockets. The first line is the header and is skipped; an empty line is
// skipped. Every other line must parse, listening or not, or the whole
// table is refused (errSocketTable): a row passed over could be another
// account's listener. A row is fields separated by spaces: the slot
// ("<digits>:"), the local address, the remote address, the state as two
// hexadecimal digits, three more, and the owner's number in decimal as the
// eighth. The local address is the address in hexadecimal (8 digits for
// IPv4, 32 for IPv6, each group of 8 a 32-bit word in the machine's own
// byte order), ":" and the port as 4 hexadecimal digits. A row counts when
// its state is 0A (listening). It is a pure function.
func parseSocketTable(b []byte, v6 bool) ([]Socket, error) {
	lines := strings.Split(string(b), "\n")
	if len(lines) == 0 {
		return nil, errSocketTable
	}
	head := strings.Fields(lines[0])
	if len(head) == 0 || head[0] != "sl" {
		return nil, errSocketTable
	}
	var out []Socket
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		s, state, ok := parseSocketRow(f, v6)
		if !ok {
			return nil, errSocketTable
		}
		if state == tcpListen {
			out = append(out, s)
		}
	}
	return out, nil
}

// parseSocketRow reads one row's fields: its socket and its state.
func parseSocketRow(f []string, v6 bool) (Socket, string, bool) {
	if len(f) < 8 {
		return Socket{}, "", false
	}
	slot, ok := strings.CutSuffix(f[0], ":")
	if !ok || !decimal(slot) {
		return Socket{}, "", false
	}
	addrHex, portHex, ok := strings.Cut(f[1], ":")
	if !ok || len(portHex) != 4 || !hexDigits(portHex) {
		return Socket{}, "", false
	}
	addr, ok := kernelAddr(addrHex, v6)
	if !ok {
		return Socket{}, "", false
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return Socket{}, "", false
	}
	if len(f[3]) != 2 || !hexDigits(f[3]) {
		return Socket{}, "", false
	}
	uid, ok := plainUint32(f[7])
	if !ok {
		return Socket{}, "", false
	}
	return Socket{Addr: addr, Port: int(port), UID: uid}, strings.ToUpper(f[3]), true
}

// kernelAddr reads an address as the kernel's tables write it: 8
// hexadecimal digits for IPv4, or 32 for IPv6, each group of 8 a 32-bit
// word written as a number in the machine's own byte order.
func kernelAddr(s string, v6 bool) (netip.Addr, bool) {
	want := 8
	if v6 {
		want = 32
	}
	if len(s) != want || !hexDigits(s) {
		return netip.Addr{}, false
	}
	var raw [16]byte
	for i := 0; i < len(s)/8; i++ {
		w, err := strconv.ParseUint(s[8*i:8*i+8], 16, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		binary.NativeEndian.PutUint32(raw[4*i:], uint32(w))
	}
	if !v6 {
		return netip.AddrFrom4([4]byte(raw[:4])), true
	}
	return netip.AddrFrom16(raw), true
}

func hexDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return s != ""
}

func decimal(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// takesLoopback reports whether a socket listening on a takes connections
// to 127.0.0.1: 127.0.0.1 itself, 0.0.0.0, the same two as IPv4 addresses
// mapped into IPv6, and :: (which takes IPv4 connections too unless set
// otherwise, which blue cannot see, so it counts).
func takesLoopback(a netip.Addr) bool {
	if a == netip.IPv6Unspecified() {
		return true
	}
	a = a.Unmap()
	return a == netip.AddrFrom4([4]byte{127, 0, 0, 1}) || a == netip.IPv4Unspecified()
}

// portMine is the rule of who may ask for a name for a port (SPEC §6,
// "Before phase B is built", item 10): at least one socket of socks
// listens on port for connections to 127.0.0.1, and every socket listening
// on port, on any address, is asker's. It is a pure function.
func portMine(socks []Socket, port int, asker uint32) bool {
	loopback := false
	for _, s := range socks {
		if s.Port != port {
			continue
		}
		if s.UID != asker {
			return false
		}
		if takesLoopback(s.Addr) {
			loopback = true
		}
	}
	return loopback
}

// readSocketTables reads the machine's listening TCP sockets from the
// kernel's tables, each at most maxTableBytes. A machine without IPv6 has
// no table for it, and so no IPv6 sockets.
func readSocketTables() ([]Socket, error) {
	v4, err := readTable(tcp4Table)
	if err != nil {
		return nil, errSocketTable
	}
	out, err := parseSocketTable(v4, false)
	if err != nil {
		return nil, err
	}
	v6, err := readTable(tcp6Table)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, errSocketTable
	}
	more, err := parseSocketTable(v6, true)
	if err != nil {
		return nil, err
	}
	return append(out, more...), nil
}

func readTable(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxTableBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxTableBytes {
		return nil, errSocketTable
	}
	return b, nil
}

// listeners returns the machine's listening TCP sockets, by
// Config.Listeners or from the kernel's tables.
func (p *portal) listeners() ([]Socket, error) {
	if p.cfg.Listeners != nil {
		return p.cfg.Listeners()
	}
	return readSocketTables()
}
