//go:build browsers || realbrowsers

package browsers

import (
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// front stands where a browser's own connections to port 443 would arrive:
// the browsers of the direct runs connect to it, it reads each connection's
// first record to count the server name asked for, and pipes the connection
// to red. It reads no more of what passes.
type front struct {
	ln     net.Listener
	target string
	suffix string // only server names with this suffix are piped on

	mu     sync.Mutex
	conns  map[string]int // by the server name of the handshake
	nextID int
	trace  []frontEvent
}

// frontEvent is one TLS application-data record seen passing: when, on which
// connection (numbered in the order of arrival) and for which server name,
// and whether the browser sent it. Records are read by their headers only.
type frontEvent struct {
	at         time.Time
	conn       int
	name       string
	fromClient bool
}

func startFront(t *testing.T, target string) *front {
	t.Helper()
	return startFrontFor(t, target, ".example.test")
}

// startFrontFor is startFront for the server names that end in suffix.
func startFrontFor(t *testing.T, target, suffix string) *front {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &front{ln: ln, target: target, suffix: suffix, conns: map[string]int{}}
	var open sync.WaitGroup
	var live sync.Map
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			live.Store(c, true)
			open.Add(1)
			go func() {
				defer open.Done()
				defer live.Delete(c)
				f.handle(c)
			}()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		live.Range(func(k, _ any) bool { k.(net.Conn).Close(); return true })
		open.Wait()
	})
	return f
}

func (f *front) port() string {
	_, p, _ := net.SplitHostPort(f.ln.Addr().String())
	return p
}

func (f *front) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.conns = map[string]int{}
	f.trace = nil
}

// events is a copy of the application-data records seen since the last reset.
func (f *front) events() []frontEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]frontEvent(nil), f.trace...)
}

// report is the connections made, by server name.
func (f *front) report() map[string]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]int{}
	for k, v := range f.conns {
		out[k] = v
	}
	return out
}

func (f *front) handle(down net.Conn) {
	defer down.Close()
	head := make([]byte, 5)
	if _, err := io.ReadFull(down, head); err != nil {
		return
	}
	rec := make([]byte, int(head[3])<<8|int(head[4]))
	if _, err := io.ReadFull(down, rec); err != nil {
		return
	}
	// A browser's own traffic to its makers' servers goes nowhere.
	name := serverNameOf(rec)
	if !strings.HasSuffix(name, f.suffix) {
		return
	}
	f.mu.Lock()
	f.conns[name]++
	f.nextID++
	id := f.nextID
	f.mu.Unlock()
	up, err := net.DialTimeout("tcp", f.target, 5*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	if _, err := up.Write(append(head, rec...)); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn, fromClient bool) {
		f.copyTapped(dst, src, id, name, fromClient)
		if c, ok := dst.(*net.TCPConn); ok {
			c.CloseWrite()
		}
		done <- struct{}{}
	}
	go pipe(up, down, true)
	go pipe(down, up, false)
	<-done
	<-done
}

// copyTapped copies src to dst, noting the time of each application-data
// record by its header, which is in the clear. The stream starts at a record
// boundary.
func (f *front) copyTapped(dst, src net.Conn, id int, name string, fromClient bool) {
	var hdr [5]byte
	have, skip := 0, 0
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
			for _, b := range buf[:n] {
				if skip > 0 {
					skip--
					continue
				}
				hdr[have] = b
				have++
				if have < len(hdr) {
					continue
				}
				have = 0
				skip = int(hdr[3])<<8 | int(hdr[4])
				if hdr[0] == 23 {
					f.mu.Lock()
					f.trace = append(f.trace, frontEvent{time.Now(), id, name, fromClient})
					f.mu.Unlock()
				}
			}
		}
		if err != nil {
			return
		}
	}
}

// serverNameOf is the server name in the body of a ClientHello's record, or
// "?" if there is none to read.
func serverNameOf(rec []byte) string {
	take := func(n int) []byte {
		if n > len(rec) {
			return nil
		}
		b := rec[:n]
		rec = rec[n:]
		return b
	}
	num := func(b []byte) int {
		n := 0
		for _, c := range b {
			n = n<<8 | int(c)
		}
		return n
	}
	// handshake type and length, version, random, then the three lists.
	if h := take(4); h == nil || h[0] != 1 || take(2+32) == nil {
		return "?"
	}
	for _, size := range []int{1, 2, 1} {
		l := take(size)
		if l == nil || take(num(l)) == nil {
			return "?"
		}
	}
	l := take(2)
	if l == nil {
		return "?"
	}
	exts := take(num(l))
	for len(exts) >= 4 {
		kind, size := num(exts[:2]), num(exts[2:4])
		if 4+size > len(exts) {
			return "?"
		}
		body := exts[4 : 4+size]
		exts = exts[4+size:]
		if kind == 0 && len(body) >= 5 {
			if n := num(body[3:5]); 5+n <= len(body) {
				return string(body[5 : 5+n])
			}
		}
	}
	return "?"
}
