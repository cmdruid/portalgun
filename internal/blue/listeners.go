package blue

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Socket is a row of the kernel's tables of TCP sockets: the socket's local
// address and port, its remote address and port (the unspecified address
// and 0 for a listening socket), its state, and the number of the account
// that owns it.
type Socket struct {
	Addr       netip.Addr
	Port       int
	Remote     netip.Addr
	RemotePort int
	State      uint8
	UID        uint32
}

// The states of a row that blue's rules read (the kernel's numbering).
const (
	// TCPEstablished is a connected socket, one waiting in its listener's
	// queue to be accepted included.
	TCPEstablished uint8 = 0x01
	// TCPListen is a listening socket.
	TCPListen uint8 = 0x0A
)

// The kernel's tables of TCP sockets (SPEC §6, "Before phase B is built",
// Tested: blue can read them under its unit's confinement).
const (
	tcp4Table     = "/proc/net/tcp"
	tcp6Table     = "/proc/net/tcp6"
	maxTableBytes = 16 << 20
)

// The check of the port (portCheck): how many times the tables are read
// for the row of blue's connection, and how long the connection may take
// by default.
const (
	portReadings     = 5
	defaultPortWait  = 2 * time.Second
	loopbackAddrText = "127.0.0.1"
)

// errSocketTable is a table of sockets that could not be read, or holds a
// row that does not parse. It holds nothing of the table.
var errSocketTable = errors.New("blue: the machine's table of sockets cannot be read")

// parseSocketTable reads one of the kernel's tables of TCP sockets
// (/proc/net/tcp, or /proc/net/tcp6 if v6) and returns every row. The first
// line is the header and is skipped; an empty line is skipped. Every other
// line must parse, or the whole table is refused (errSocketTable): a row
// passed over could be the one that matters. A row is fields separated by
// spaces: the slot ("<digits>:"), the local address, the remote address,
// the state as two hexadecimal digits, three more, and the owner's number
// in decimal as the eighth. An address is the address in hexadecimal (8
// digits for IPv4, 32 for IPv6, each group of 8 a 32-bit word in the
// machine's own byte order), ":" and the port as 4 hexadecimal digits. It
// is a pure function.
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
		s, ok := parseSocketRow(f, v6)
		if !ok {
			return nil, errSocketTable
		}
		out = append(out, s)
	}
	return out, nil
}

// parseSocketRow reads one row's fields.
func parseSocketRow(f []string, v6 bool) (Socket, bool) {
	if len(f) < 8 {
		return Socket{}, false
	}
	slot, ok := strings.CutSuffix(f[0], ":")
	if !ok || !decimal(slot) {
		return Socket{}, false
	}
	addr, port, ok := kernelAddrPort(f[1], v6)
	if !ok {
		return Socket{}, false
	}
	remote, remotePort, ok := kernelAddrPort(f[2], v6)
	if !ok {
		return Socket{}, false
	}
	if len(f[3]) != 2 || !hexDigits(f[3]) {
		return Socket{}, false
	}
	state, err := strconv.ParseUint(f[3], 16, 8)
	if err != nil {
		return Socket{}, false
	}
	uid, ok := plainUint32(f[7])
	if !ok {
		return Socket{}, false
	}
	return Socket{Addr: addr, Port: port, Remote: remote, RemotePort: remotePort, State: uint8(state), UID: uid}, true
}

// kernelAddrPort reads an address and port as the kernel's tables write
// them: the address (kernelAddr), ":" and the port as 4 hexadecimal digits.
func kernelAddrPort(s string, v6 bool) (netip.Addr, int, bool) {
	addrHex, portHex, ok := strings.Cut(s, ":")
	if !ok || len(portHex) != 4 || !hexDigits(portHex) {
		return netip.Addr{}, 0, false
	}
	addr, ok := kernelAddr(addrHex, v6)
	if !ok {
		return netip.Addr{}, 0, false
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	return addr, int(port), true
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

// portAnswer is what the rule of the port makes of one reading of the
// tables.
type portAnswer int

const (
	// portUnseen: the other end of blue's connection is not among the rows
	// read. A reading of the tables can pass over a row (a socket listed
	// before it closed between two reads), so the tables are read again.
	portUnseen portAnswer = iota
	// portYours: the asker took blue's connection, and every socket
	// listening on the port is the asker's.
	portYours
	// portNotYours: another account took blue's connection, or another
	// account also listens on the port.
	portNotYours
)

// portRule is the rule of who may ask for a name for a port, over one
// reading of the tables (SPEC §6, "A name's account": blue refuses the
// request unless the asking account is the one listening on that port).
// Blue has connected to 127.0.0.1:port, as it does when it forwards, and
// near is its own end of that connection. Two conditions must hold:
//
//  1. The other end of that connection, the row whose local address and
//     port are 127.0.0.1:port (or the same mapped into IPv6) and whose
//     remote address and port are near, is the asker's. That socket was
//     made by the listener that took the connection and carries its
//     owner's number, while it waits to be accepted too. No other row can
//     pass for it: another account would need a socket with exactly those
//     four values, and it can neither bind 127.0.0.1:port while the
//     owner's listener holds it (the kernel refuses the address in use,
//     and shares a port with SO_REUSEPORT only between sockets of one
//     account) nor make a second socket of a pair of ends already in use
//     by blue's connection. Every such row must be the asker's; with none,
//     the answer is portUnseen.
//  2. Every socket listening on port, on any address, is the asker's.
//
// The first condition alone decides who takes connections to 127.0.0.1;
// it does not rest on the reading being complete, since a row passed over
// only makes the answer portUnseen. It is a pure function.
func portRule(socks []Socket, port int, near netip.AddrPort, asker uint32) portAnswer {
	lo := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	found := false
	for _, s := range socks {
		if s.State == TCPListen || s.Port != port || s.Addr.Unmap() != lo ||
			s.RemotePort != int(near.Port()) || s.Remote.Unmap() != near.Addr().Unmap() {
			continue
		}
		if s.UID != asker {
			return portNotYours
		}
		found = true
	}
	if !found {
		return portUnseen
	}
	for _, s := range socks {
		if s.State == TCPListen && s.Port == port && s.UID != asker {
			return portNotYours
		}
	}
	return portYours
}

// The reasons portCheck gives for the log; fixed words.
const (
	portReasonNoTaker = "nothing takes connections to 127.0.0.1 on the port"
	portReasonUnread  = "sockets unread"
	portReasonUnseen  = "the connection not found in the tables"
	portReasonNotMine = "port not yours"
)

// portReasonUnfinished is the reason checkPorts gives a port whose check
// did not finish before its contexts ended; a fixed word.
const portReasonUnfinished = "the check did not finish in time"

// portCheck judges whether asker is the one listening on port (portRule):
// it connects to 127.0.0.1:port by dial within wait, reads the tables by
// sockets up to portReadings times while the connection is open, and closes
// the connection having sent nothing. It returns true, or false and the
// reason. Nothing taking the connection in time, a reading that fails, or
// the connection's other end never seen, refuse. It is checkPorts for one
// port.
func portCheck(ctx context.Context, dial func(context.Context, int) (net.Conn, error),
	sockets func() ([]Socket, error), wait time.Duration, port int, asker uint32) (bool, string) {
	at := ownedPort{port: port, uid: asker}
	res, _ := checkPorts(ctx, ctx, dial, sockets, wait, 1, []ownedPort{at})
	return res[at] == "", res[at]
}

// portOpening is one port's connection in checkPorts: blue's own end of it, or
// why there is none; slow says the opening waited its whole time or was cut
// short.
type portOpening struct {
	c      net.Conn
	near   netip.AddrPort
	reason string
	slow   bool
}

// openPort connects to port by dial within wait, under ctx. An opening that
// fails while ctx is live is nothing taking the connection
// (portReasonNoTaker); one that fails because ctx ended did not finish
// (portReasonUnfinished), and neither is tried once ctx has ended.
func openPort(ctx context.Context, dial func(context.Context, int) (net.Conn, error), wait time.Duration, port int) portOpening {
	if ctx.Err() != nil {
		return portOpening{reason: portReasonUnfinished}
	}
	dctx, cancel := context.WithTimeout(ctx, wait)
	c, err := dial(dctx, port)
	waited := dctx.Err() != nil
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return portOpening{reason: portReasonUnfinished, slow: true}
		}
		return portOpening{reason: portReasonNoTaker, slow: waited}
	}
	ta, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok {
		c.Close()
		return portOpening{reason: portReasonNoTaker}
	}
	return portOpening{c: c, near: ta.AddrPort()}
}

// checkPorts is portCheck for many ports and askers at once, as the pass of
// the owners runs it (ownersPass): it opens a connection to each port once,
// by workers side by side, each opening within wait and none begun or
// waited for once dialCtx has ended; then, with every connection open, it
// reads the tables once for all of them, and again (up to portReadings
// readings in all) only for those whose connection's other end was not
// seen; then it closes every connection, having sent nothing. Its answer
// for each of ats is the reason portCheck would give, "" for yours; a port
// whose check did not finish, its opening cut short by dialCtx or its
// readings by readCtx, has portReasonUnfinished. It also returns the ports
// whose opening was slow (portOpening.slow).
func checkPorts(dialCtx, readCtx context.Context, dial func(context.Context, int) (net.Conn, error),
	sockets func() ([]Socket, error), wait time.Duration, workers int, ats []ownedPort) (map[ownedPort]string, map[int]bool) {
	index := map[int]int{}
	var ports []int
	for _, at := range ats {
		if _, ok := index[at.port]; !ok {
			index[at.port] = len(ports)
			ports = append(ports, at.port)
		}
	}
	open := make([]portOpening, len(ports))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range max(1, min(workers, len(ports))) {
		wg.Go(func() {
			for i := range jobs {
				open[i] = openPort(dialCtx, dial, wait, ports[i])
			}
		})
	}
	for i := range ports {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	defer func() {
		for _, o := range open {
			if o.c != nil {
				o.c.Close()
			}
		}
	}()
	slow := map[int]bool{}
	for i, o := range open {
		if o.slow {
			slow[ports[i]] = true
		}
	}

	res := make(map[ownedPort]string, len(ats))
	var pending []ownedPort
	seen := map[ownedPort]bool{}
	for _, at := range ats {
		if seen[at] {
			continue
		}
		seen[at] = true
		if o := open[index[at.port]]; o.c == nil {
			res[at] = o.reason
			continue
		}
		pending = append(pending, at)
	}
	for range portReadings {
		if len(pending) == 0 || readCtx.Err() != nil {
			break
		}
		socks, err := sockets()
		if err != nil {
			why := portReasonUnread
			if readCtx.Err() != nil {
				why = portReasonUnfinished
			}
			for _, at := range pending {
				res[at] = why
			}
			pending = nil
			break
		}
		var still []ownedPort
		for _, at := range pending {
			switch portRule(socks, at.port, open[index[at.port]].near, at.uid) {
			case portYours:
				res[at] = ""
			case portNotYours:
				res[at] = portReasonNotMine
			default:
				still = append(still, at)
			}
		}
		pending = still
	}
	for _, at := range pending {
		res[at] = portReasonUnseen
		if readCtx.Err() != nil {
			res[at] = portReasonUnfinished
		}
	}
	return res, slow
}

// dialLoopback connects to 127.0.0.1:port, as the forwarder does.
func dialLoopback(ctx context.Context, port int) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp4", net.JoinHostPort(loopbackAddrText, strconv.Itoa(port)))
}

// readSocketTables reads every row of the kernel's tables of TCP sockets,
// each table at most maxTableBytes. A machine without IPv6 has no table for
// it, and so no IPv6 sockets.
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

// portYours is portCheck with the pieces of Config: Sockets, DialPort and
// PortWait, or the kernel's tables, a real connection and two seconds.
func (p *portal) portYours(port int, asker uint32) (bool, string) {
	sockets, dial, wait := p.portPieces()
	return portCheck(context.Background(), dial, sockets, wait, port, asker)
}

// portPieces are the pieces of Config the check of a port uses, with their
// defaults.
func (p *portal) portPieces() (func() ([]Socket, error), func(context.Context, int) (net.Conn, error), time.Duration) {
	sockets, dial, wait := p.cfg.Sockets, p.cfg.DialPort, p.cfg.PortWait
	if sockets == nil {
		sockets = readSocketTables
	}
	if dial == nil {
		dial = dialLoopback
	}
	if wait <= 0 {
		wait = defaultPortWait
	}
	return sockets, dial, wait
}
