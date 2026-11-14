package red

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// patientTunnel is a blue end's tunnel timers that never declare red dead
// within a test, whatever red sends or does not.
func patientTunnel() tunnel.Config {
	return tunnel.Config{KeepAlive: 100 * time.Millisecond, DeadAfter: time.Minute, HandshakeTimeout: 3 * time.Second}
}

// muteProxy carries one connection to red and back. Once mute is set it
// still passes everything blue sends, but drops everything red sends: a blue
// end that, to red, keeps its tunnel alive and answers nothing.
type muteProxy struct {
	addr string
	mute atomic.Bool
	wg   sync.WaitGroup
}

func (f *fixture) newMuteProxy() *muteProxy {
	f.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.t.Fatal(err)
	}
	p := &muteProxy{addr: ln.Addr().String()}
	var conns []net.Conn
	var mu sync.Mutex
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		blue, err := ln.Accept()
		_ = ln.Close()
		if err != nil {
			return
		}
		red, err := net.Dial("tcp", f.addr)
		if err != nil {
			_ = blue.Close()
			return
		}
		mu.Lock()
		conns = append(conns, blue, red)
		mu.Unlock()
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			_, _ = io.Copy(red, blue)
		}()
		buf := make([]byte, 32<<10)
		for {
			n, err := red.Read(buf)
			if n > 0 && !p.mute.Load() {
				if _, werr := blue.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	f.t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		p.wg.Wait()
	})
	return p
}

// dialPatient connects p's tunnel to addr with patientTunnel's timers. It
// reads red's control messages only if read is set, and never accepts a
// stream.
func (f *fixture) dialPatient(p *testPortal, addr string, read bool) *tunnel.Blue {
	f.t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		f.t.Fatal(err)
	}
	id, err := tunnel.NewIdentity(p.key)
	if err != nil {
		f.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	b, err := tunnel.Dial(ctx, conn, tunnelHost, id, []int{1}, func([]byte, signed.PublicKey) error { return nil }, patientTunnel())
	if err != nil {
		f.t.Fatalf("tunnel.Dial: %v", err)
	}
	f.t.Cleanup(func() { _ = b.Close() })
	if read {
		go func() {
			for {
				if _, err := b.Receive(context.Background()); err != nil {
					return
				}
			}
		}()
	}
	testutil.Eventually(f.t, within, "portal connected", func() bool { return f.r.Connected(p.pub) })
	return b
}

// Proves SPEC §11: red waits a bounded time to open a browser's stream to a blue portal that stops taking streams; the browser's connection is then closed with nothing sent and one fixed log line.
func TestOpenStreamDeadline(t *testing.T) {
	f := newFixture(t, fixtureOpts{config: func(c *Config) {
		c.Tunnel.MaxStreams = 1 // two streams may wait unanswered; a third waits for a place
		c.OpenTimeout = 300 * time.Millisecond
	}})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	proxy := f.newMuteProxy()
	f.dialPatient(p, proxy.addr, true)
	proxy.mute.Store(true)

	hello := rawHello(t, "app."+zone, nil)
	var open []net.Conn
	for range 2 {
		c := f.dial()
		if _, err := c.Write(hello); err != nil {
			t.Fatal(err)
		}
		open = append(open, c)
	}
	// Both have their stream, with nobody at the other end.
	f.waitCounts("two browsers", func(c counts) bool { return c.browsers == 2 })
	start := time.Now()
	f.sendRefused(hello)
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("closed after %v", d)
	}
	f.waitLog("connection closed: the portal did not take its stream in time")
	f.waitCounts("the two still held", func(c counts) bool { return c.browsers == 2 && c.total == 2 })
	if !f.r.Connected(p.pub) {
		t.Fatal("the tunnel ended")
	}
	for _, c := range open {
		_ = c.Close()
	}
	f.waitTotal(0)
}

// senderWoken reports whether the sender of key's tunnel has taken its last
// request to send, or there is no tunnel.
func (f *fixture) senderWoken(key signed.PublicKey) bool {
	s := f.r.impl
	s.mu.Lock()
	pt := s.portals[key]
	s.mu.Unlock()
	return pt == nil || len(pt.wake) == 0
}

// bigHosts returns n names of the zone, each with a label of 63 bytes, for a
// grant as large as a grant of n names may be: no more than grant.MaxNames, so
// a test fills the tunnel's window with many updates.
func bigHosts(n int, tag string) []string {
	hosts := make([]string, n)
	for i := range hosts {
		label := tag + strconv.Itoa(i)
		hosts[i] = label + strings.Repeat("x", 63-len(label)) + "." + zone
	}
	return hosts
}

// Proves SPEC §10: a blue portal that keeps its tunnel alive but takes no update on its control stream has its tunnel closed once one send is not done in time, with one fixed log line, instead of stalling every later update.
func TestSendDeadline(t *testing.T) {
	f := newFixture(t, fixtureOpts{config: func(c *Config) { c.SendTimeout = 300 * time.Millisecond }})
	p := newPortal(t, "alpha")
	statement := f.goodStatement(1)
	f.load(statement, f.grantFor(p, 1, bigHosts(grant.MaxNames, "a")...))
	f.serve()
	f.dialPatient(p, f.addr, false)
	for i := 2; i < 2000 && f.r.Connected(p.pub); i++ {
		f.load(statement, f.grantFor(p, int64(i), bigHosts(grant.MaxNames, "s"+strconv.Itoa(i)+"-")...))
		testutil.Eventually(t, within, "the sender woken, or the tunnel gone", func() bool {
			return f.senderWoken(p.pub) || !f.r.Connected(p.pub)
		})
	}
	testutil.Eventually(t, within, "the tunnel closed", func() bool { return !f.r.Connected(p.pub) })
	f.waitLog("tunnel closed: the portal did not take an update in time")
}

// Proves SPEC §10: a portal that does not take an update in time has its
// tunnel closed with one fixed log line, judged by what the tunnel's send
// reports and not by whether red's own timer for the same moment has run yet.
func TestSendLateByTheTunnelsWord(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	f.dialPatient(p, f.addr, true)
	s := f.r.impl
	s.mu.Lock()
	pt := s.portals[p.pub]
	s.mu.Unlock()
	// What the tunnel's send returns when the stream's deadline timer has
	// fired part way through a message: the context has not yet run its own.
	late := fmt.Errorf("%w: %w", tunnel.ErrClosed, context.DeadlineExceeded)
	sent := s.sendBy(pt, func(ctx context.Context) error {
		if ctx.Err() != nil {
			t.Error("the context had already ended")
		}
		return late
	})
	if sent {
		t.Fatal("a failed send counted as sent")
	}
	testutil.Eventually(t, within, "the tunnel closed", func() bool { return !f.r.Connected(p.pub) })
	f.waitLog("tunnel closed: the portal did not take an update in time")
}
