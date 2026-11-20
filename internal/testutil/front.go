package testutil

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
)

// FrontHost is the name under which programs reach the test authority
// through an AuthorityFront: one the authority's HTTPS certificate holds,
// and one every machine's resolver answers with loopback.
const FrontHost = "localhost"

// AuthorityFront is a TCP front before the test authority, on a loopback
// port of its own, that tells the connections the gateway's relay made to
// the authority from any other ("Proposed for phase P", D-12: a machine
// reaches its authority only through the gateway's relay). The relay
// announces each connection it makes, before it makes it, through Admit,
// which a test world gives red as its relay's admission of loopback
// (red.RelayTest.Admit); every connection the front accepts that no such
// announcement accounts for, outside Direct, is counted as unrelayed. The
// bytes pass unread: TLS is end to end with the authority.
type AuthorityFront struct {
	// DirectoryURL is the authority's directory through the front,
	// "https://localhost:<port>/dir".
	DirectoryURL string
	// Port is the front's port, which the relay is allowed to dial
	// (red.RelayTest.Port) and blue to name (bluecmd.Options.RelayTestPorts).
	Port uint16

	wg sync.WaitGroup

	mu        sync.Mutex
	lns       []net.Listener
	pending   int // connections the relay announced and the front has not yet accepted
	direct    int // Direct calls under way
	relayed   int
	directs   int
	unrelayed int
	live      map[net.Conn]struct{}
	closed    bool
}

// FrontCounts are the connections an AuthorityFront accepted so far.
type FrontCounts struct {
	// Relayed were announced by the relay; Direct were accepted while a
	// Direct call was under way (a machine's setup reaches the authority
	// from its own address); Unrelayed are every other.
	Relayed, Direct, Unrelayed int
}

// StartAuthorityFront starts a front before p on a loopback port the system
// chooses.
func StartAuthorityFront(p *Pebble) (*AuthorityFront, error) {
	f := &AuthorityFront{live: make(map[net.Conn]struct{})}
	u, port, err := f.Also(p)
	if err != nil {
		return nil, err
	}
	f.DirectoryURL, f.Port = u, port
	return f, nil
}

// Also puts a second authority behind the front, on a port of its own,
// counted with the first, and returns its directory through the front and
// that port.
func (f *AuthorityFront) Also(p *Pebble) (string, uint16, error) {
	u, err := url.Parse(p.DirectoryURL)
	if err != nil {
		return "", 0, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", 0, err
	}
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		_ = ln.Close()
		return "", 0, errors.New("testutil: the front is closed")
	}
	f.lns = append(f.lns, ln)
	f.wg.Add(1)
	f.mu.Unlock()
	go f.accept(ln, u.Host)
	port := ln.Addr().(*net.TCPAddr).Port
	return "https://" + FrontHost + ":" + strconv.Itoa(port) + u.Path, uint16(port), nil
}

// Remove stops the front of the authority at port, which Also returned,
// and closes its connections.
func (f *AuthorityFront) Remove(port uint16) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, ln := range f.lns {
		if ln.Addr().(*net.TCPAddr).Port == int(port) {
			_ = ln.Close()
			f.lns = append(f.lns[:i], f.lns[i+1:]...)
			return
		}
	}
}

// Admit is the relay's admission of an address its rule refuses
// (red.RelayTest.Admit): 127.0.0.1, where the front listens, and nothing
// else. Each address admitted is a connection the relay is about to make,
// counted as announced.
func (f *AuthorityFront) Admit(a netip.Addr) bool {
	if a != netip.AddrFrom4([4]byte{127, 0, 0, 1}) {
		return false
	}
	f.mu.Lock()
	f.pending++
	f.mu.Unlock()
	return true
}

// Direct runs fn with connections from elsewhere than the relay allowed:
// what a machine's setup sends from its own address.
func (f *AuthorityFront) Direct(fn func()) {
	f.mu.Lock()
	f.direct++
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.direct--
		f.mu.Unlock()
	}()
	fn()
}

// Counts returns the connections accepted so far.
func (f *AuthorityFront) Counts() FrontCounts {
	f.mu.Lock()
	defer f.mu.Unlock()
	return FrontCounts{Relayed: f.relayed, Direct: f.directs, Unrelayed: f.unrelayed}
}

// Close stops the front and closes every connection through it.
func (f *AuthorityFront) Close() error {
	f.mu.Lock()
	f.closed = true
	for c := range f.live {
		_ = c.Close()
	}
	for _, ln := range f.lns {
		_ = ln.Close()
	}
	f.lns = nil
	f.mu.Unlock()
	f.wg.Wait()
	return nil
}

func (f *AuthorityFront) accept(ln net.Listener, to string) {
	defer f.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		f.mu.Lock()
		switch {
		case f.pending > 0:
			f.pending--
			f.relayed++
		case f.direct > 0:
			f.directs++
		default:
			f.unrelayed++
		}
		if f.closed {
			f.mu.Unlock()
			_ = c.Close()
			continue
		}
		f.live[c] = struct{}{}
		f.wg.Add(1)
		f.mu.Unlock()
		go f.splice(c, to)
	}
}

func (f *AuthorityFront) splice(c net.Conn, to string) {
	defer f.wg.Done()
	defer func() {
		f.mu.Lock()
		delete(f.live, c)
		f.mu.Unlock()
		_ = c.Close()
	}()
	up, err := net.Dial("tcp", to)
	if err != nil {
		return
	}
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		_ = up.Close()
		return
	}
	f.live[up] = struct{}{}
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		delete(f.live, up)
		f.mu.Unlock()
		_ = up.Close()
	}()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); closeWrite(up); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); closeWrite(c); done <- struct{}{} }()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}
