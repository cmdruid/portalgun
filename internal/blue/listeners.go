package blue

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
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
	// TCPTimeWait is a socket of a connection both ends have closed, kept
	// for a while by the kernel with no owner.
	TCPTimeWait uint8 = 0x06
	// TCPListen is a listening socket.
	TCPListen uint8 = 0x0A
)

// The kernel's tables of TCP sockets (SPEC §6, "Before phase B is built",
// Tested: blue can read them under its unit's confinement).
//
// A table is read as a stream, a row at a time, and only the rows a check
// asks about are kept (tableQuery), so its size costs time, not memory. It
// is still bounded, at maxTableBytes, against a file that never ends. The
// bound is one the kernel's own limits keep a real table under, so that a
// bystander cannot reach it as it could the 16 MiB of before (a review of
// phase C): a row is 150 bytes in the IPv4 table and 178 in the IPv6 one,
// and the sockets an account can leave in a table without holding a
// descriptor are those in TIME_WAIT (at most net.ipv4.tcp_max_tw_buckets,
// 262,144 by default) and those orphaned (at most net.ipv4.tcp_max_orphans,
// likewise), both for the whole machine: some 90 MiB at most in either
// table. Reaching 256 MiB takes at least 1.2 million more sockets in one
// table, each held open by a descriptor, which the account's
// own limits bound and the admin sees; and a pass of the owners gives up a
// reading that outlasts its deadline (checkPorts) whatever its size. A row
// longer than maxRowBytes, ten times a real one, is refused.
const (
	tcp4Table     = "/proc/net/tcp"
	tcp6Table     = "/proc/net/tcp6"
	maxTableBytes = 256 << 20
	maxRowBytes   = 4096
	// rowsPerLook is how many rows are read between two looks at whether
	// the reading's context has ended.
	rowsPerLook = 4096
)

// The check of the port (portCheck): in how many readings of the tables
// the row of blue's connection may go unseen; how many readings there are
// at most in all, and how long blue pauses between two of them, while that
// row has no owner yet (portUnaccepted); and how long the connection may
// take by default, its acceptance included. With these, a service has
// about a second (19 pauses of 50 ms, between 20 readings) to accept blue's
// connection, and never more than the connection's own wait.
const (
	portReadings       = 5
	portAcceptReadings = 20
	portAcceptPause    = 50 * time.Millisecond
	defaultPortWait    = 2 * time.Second
	loopbackAddrText   = "127.0.0.1"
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
// machine's own byte order), ":" and the port as 4 hexadecimal digits. A
// line longer than maxRowBytes is refused. It is a pure function
// (scanSocketTable over b, keeping every row).
func parseSocketTable(b []byte, v6 bool) ([]Socket, error) {
	return scanSocketTable(context.Background(), bytes.NewReader(b), v6, int64(len(b)), nil)
}

// scanSocketTable is parseSocketTable over a stream: it reads r a line at a
// time, parses every row, and keeps those q keeps (all, if q is nil). It
// refuses (errSocketTable) a table of more than limit bytes, any row that
// does not parse, and a reading whose ctx ends before it is done; it holds
// nothing of the table but the rows kept.
func scanSocketTable(ctx context.Context, r io.Reader, v6 bool, limit int64, q *tableQuery) ([]Socket, error) {
	lr := &io.LimitedReader{R: r, N: limit + 1}
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, 0, 512), maxRowBytes)
	if !sc.Scan() {
		return nil, errSocketTable
	}
	head := strings.Fields(sc.Text())
	if len(head) == 0 || head[0] != "sl" {
		return nil, errSocketTable
	}
	var out []Socket
	for n := 1; sc.Scan(); n++ {
		if n%rowsPerLook == 0 && ctx.Err() != nil {
			return nil, errSocketTable
		}
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		s, ok := parseSocketRow(f, v6)
		if !ok {
			return nil, errSocketTable
		}
		if q.keep(s) {
			out = append(out, s)
		}
	}
	if sc.Err() != nil || lr.N <= 0 || ctx.Err() != nil {
		return nil, errSocketTable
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
	// portYours: the asker's socket took blue's connection.
	portYours
	// portNotYours: another account's socket took blue's connection.
	portNotYours
	// portUnaccepted: the other end of blue's connection is in the tables
	// with no owner (the kernel writes 0): the connection waits in its
	// listener's queue to be accepted, or root's socket took it. Who has
	// the port is not known yet, so the tables are read again, after a
	// pause, while the connection stays open.
	portUnaccepted
)

// portRule is the rule of who may ask for a name for a port, over one
// reading of the tables (SPEC §6, "A name's account": blue refuses the
// request unless the socket that takes blue's own connection to
// 127.0.0.1 on that port is the asker's). Blue has connected to
// 127.0.0.1:port, as it does when it forwards, and near is its own end of
// that connection. The other end of that connection, the row whose local
// address and port are 127.0.0.1:port (or the same mapped into IPv6) and
// whose remote address and port are near, must be the asker's. That socket
// was made by the listener that took the connection, but it carries its
// owner's number only once the service has accepted it: while it waits in
// the listener's queue, the kernel writes 0 for its owner, as it does for
// root's sockets and for a socket no descriptor holds any more. So a row
// with 0 says nothing of who has the port, and asks for another reading
// (portUnaccepted), whoever asks: root never asks for a name and is never
// a name's account, so 0 is never taken for the asker. A row in TIME_WAIT is not read at all:
// blue's connection is open, so its other end cannot be in TIME_WAIT, and
// such a row is a lingering one of an older connection between the same
// two ends (it has no owner either). No other row can pass for the other
// end: another account would need a socket with exactly those four values,
// and it can neither bind 127.0.0.1:port while the owner's listener holds
// it (the kernel refuses the address in use, and shares a port with
// SO_REUSEPORT only between sockets of one account) nor make a second
// socket of a pair of ends already in use by blue's connection. So a row
// with another account's number (not 0) refuses at once (portNotYours); a
// row with 0 and none of another account makes the answer portUnaccepted;
// and only rows that are all the asker's make it portYours. With none, the
// answer is portUnseen. Only that socket is judged: a socket listening on
// another address of the port never takes blue's connection, and what is
// listening is not read at all. The answer does not rest on the reading
// being complete, since a row passed over only makes the answer portUnseen
// or portUnaccepted. It is a pure function.
func portRule(socks []Socket, port int, near netip.AddrPort, asker uint32) portAnswer {
	lo := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	found, unowned := false, false
	for _, s := range socks {
		if s.State == TCPListen || s.State == TCPTimeWait || s.Port != port || s.Addr.Unmap() != lo ||
			s.RemotePort != int(near.Port()) || s.Remote.Unmap() != near.Addr().Unmap() {
			continue
		}
		switch s.UID {
		case 0:
			unowned = true
		case asker:
			found = true
		default:
			return portNotYours
		}
	}
	switch {
	case unowned:
		return portUnaccepted
	case found:
		return portYours
	}
	return portUnseen
}

// The reasons portCheck gives for the log; fixed words.
const (
	portReasonNoTaker = "nothing takes connections to 127.0.0.1 on the port"
	portReasonUnread  = "sockets unread"
	portReasonUnseen  = "the connection not found in the tables"
	portReasonNotMine = "port not yours"
	// portReasonUnaccepted: the other end of blue's connection never had an
	// owner while blue waited (portUnaccepted).
	portReasonUnaccepted = "the connection was not taken by an account in time"
)

// portReasonUnfinished is the reason checkPorts gives a port whose check
// did not finish before its contexts ended; a fixed word.
const portReasonUnfinished = "the check did not finish in time"

// portCheck judges whether the socket that takes blue's connection to port is asker's (portRule):
// it connects to 127.0.0.1:port by dial within wait, reads the tables by
// sockets while the connection is open (up to portReadings times while the
// connection's other end is unseen; while it has no owner yet, after a
// pause of portAcceptPause each time, up to portAcceptReadings times and
// within wait), and closes the connection having sent nothing. It returns
// true, or false and the reason. Nothing taking the connection in time, a
// reading that fails, the connection's other end never seen, or never
// with an owner, refuse. It is checkPorts for one port.
func portCheck(ctx context.Context, dial func(context.Context, int) (net.Conn, error),
	sockets func() ([]Socket, error), wait time.Duration, port int, asker uint32) (bool, string) {
	at := ownedPort{port: port, uid: asker}
	res, _ := checkPorts(ctx, ctx, dial, filtered(sockets), pauseFor(portAcceptPause), wait, 1, []ownedPort{at})
	return res[at] == "", res[at]
}

// tableReader reads the tables, keeping the rows a query keeps.
type tableReader func(ctx context.Context, q *tableQuery) ([]Socket, error)

// filtered is a tableReader of a reading that returns every row
// (Config.Sockets): it keeps only the rows q keeps.
func filtered(sockets func() ([]Socket, error)) tableReader {
	return func(_ context.Context, q *tableQuery) ([]Socket, error) {
		socks, err := sockets()
		if err != nil {
			return nil, err
		}
		// A new slice: socks may be the caller's own, not to be changed.
		return slices.DeleteFunc(slices.Clone(socks), func(s Socket) bool { return !q.keep(s) }), nil
	}
}

// kernelTables is the tableReader of the kernel's own tables, read as
// streams (readTablesAt).
func kernelTables(ctx context.Context, q *tableQuery) ([]Socket, error) {
	return readTablesAt(ctx, tcp4Table, tcp6Table, q)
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
// reads the tables once for all of them, and again only for those not yet
// judged: at once for a connection whose other end was not seen (at most
// portReadings unseen readings for each), and after a pause (pause, of
// portAcceptPause in production) when one's other end has no owner yet
// (portUnaccepted), so that its service has time to accept it. The
// readings are at most portAcceptReadings in all, and none follows a pause
// that wait (from the end of the openings on) or readCtx cut short; then
// it closes every connection, having sent nothing. Each reading keeps only
// the rows portRule looks at for the ports still to judge: the rows whose
// remote end is one of blue's own connections. Its answer for each of ats
// is the reason portCheck would give, "" for yours; a port whose check did
// not finish, its opening cut short by dialCtx or its readings by readCtx,
// has portReasonUnfinished, and one whose other end never had an owner,
// portReasonUnaccepted. It also returns the slow ports: those whose
// opening was slow (portOpening.slow), and those never accepted.
func checkPorts(dialCtx, readCtx context.Context, dial func(context.Context, int) (net.Conn, error),
	sockets tableReader, pause func(context.Context) bool, wait time.Duration, workers int, ats []ownedPort) (map[ownedPort]string, map[int]bool) {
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
	// unseen counts, for each port still to judge, the readings that did not
	// find its connection's other end; unowned says whether the last one
	// found it with no owner yet. A port with no owner yet is read again
	// after a pause, while the connection stays open, within wait (its
	// connection's own wait, measured from now) and at most
	// portAcceptReadings readings in all.
	unseen := map[ownedPort]int{}
	unowned := map[ownedPort]bool{}
	acceptCtx, cancelAccept := context.WithTimeout(readCtx, wait)
	defer cancelAccept()
	for reading := 0; reading < portAcceptReadings; reading++ {
		if len(pending) == 0 || readCtx.Err() != nil {
			break
		}
		if slices.ContainsFunc(pending, func(at ownedPort) bool { return unowned[at] }) && !pause(acceptCtx) {
			break
		}
		q := &tableQuery{ports: map[int]bool{}, near: map[netip.AddrPort]bool{}}
		for _, at := range pending {
			near := open[index[at.port]].near
			q.ports[at.port] = true
			q.near[netip.AddrPortFrom(near.Addr().Unmap(), near.Port())] = true
		}
		socks, err := sockets(readCtx, q)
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
			case portUnaccepted:
				unowned[at] = true
				still = append(still, at)
			default:
				unowned[at] = false
				if unseen[at]++; unseen[at] >= portReadings {
					res[at] = portReasonUnseen
					continue
				}
				still = append(still, at)
			}
		}
		pending = still
	}
	for _, at := range pending {
		switch {
		case readCtx.Err() != nil:
			res[at] = portReasonUnfinished
		case unowned[at]:
			res[at] = portReasonUnaccepted
		default:
			res[at] = portReasonUnseen
		}
	}
	// A port whose connection was never accepted kept the readings waiting:
	// it is slow, as one whose opening waited its whole time.
	for at, why := range res {
		if why == portReasonUnaccepted {
			slow[at.port] = true
		}
	}
	return res, slow
}

// pauseFor is the pause between two readings of the tables (checkPorts):
// it waits d on the machine's steady clock, and says false at once if ctx
// ends first.
func pauseFor(d time.Duration) func(context.Context) bool {
	return func(ctx context.Context) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		}
	}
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
	return readTablesAt(context.Background(), tcp4Table, tcp6Table, nil)
}

// tableQuery is what a reading of the tables keeps: the rows on ports whose
// remote end is one of near (the other ends of blue's own connections).
type tableQuery struct {
	ports map[int]bool
	near  map[netip.AddrPort]bool
}

// keep says whether q keeps s; a nil q keeps every row.
func (q *tableQuery) keep(s Socket) bool {
	if q == nil {
		return true
	}
	if !q.ports[s.Port] {
		return false
	}
	return s.State != TCPListen && q.near[netip.AddrPortFrom(s.Remote.Unmap(), uint16(s.RemotePort))]
}

// readTablesAt reads the tables at v4Path and v6Path (scanSocketTable),
// each as a stream of at most maxTableBytes, keeping the rows q keeps. A
// machine without IPv6 has no table for it, and so no IPv6 sockets.
func readTablesAt(ctx context.Context, v4Path, v6Path string, q *tableQuery) ([]Socket, error) {
	out, err := scanTableAt(ctx, v4Path, false, q)
	if err != nil {
		return nil, errSocketTable
	}
	more, err := scanTableAt(ctx, v6Path, true, q)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, errSocketTable
	}
	return append(out, more...), nil
}

// scanTableAt opens the table at path, without following a link, and reads
// it (scanSocketTable). A table that does not exist is fs.ErrNotExist.
func scanTableAt(ctx context.Context, path string, v6 bool, q *tableQuery) ([]Socket, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return scanSocketTable(ctx, f, v6, maxTableBytes, q)
}

// portYours is portCheck with the pieces of Config: Sockets, DialPort and
// PortWait, or the kernel's tables, a real connection and two seconds.
func (p *portal) portYours(port int, asker uint32) (bool, string) {
	sockets, dial, wait := p.portPieces()
	at := ownedPort{port: port, uid: asker}
	ctx := context.Background()
	res, _ := checkPorts(ctx, ctx, dial, sockets, pauseFor(portAcceptPause), wait, 1, []ownedPort{at})
	return res[at] == "", res[at]
}

// portPieces are the pieces of Config the check of a port uses, with their
// defaults: Config.Sockets, or the kernel's tables read as streams.
func (p *portal) portPieces() (tableReader, func(context.Context, int) (net.Conn, error), time.Duration) {
	dial, wait := p.cfg.DialPort, p.cfg.PortWait
	sockets := tableReader(kernelTables)
	if p.cfg.Sockets != nil {
		sockets = filtered(p.cfg.Sockets)
	}
	if dial == nil {
		dial = dialLoopback
	}
	if wait <= 0 {
		wait = defaultPortWait
	}
	return sockets, dial, wait
}
