package control

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// players lets a test play several accounts in one process: a caller binds
// its end of the connection to an abstract name that carries the account
// it plays, and the server's CallerFunc reads it back. An unbound end
// (Call's) is the account unbound; a caller playing -1 cannot be named.
type players struct {
	prefix  string
	unbound uint32
	n       atomic.Int64
}

func newPlayers(t *testing.T, unbound uint32) *players {
	return &players{prefix: "pg-ctl-" + strconv.Itoa(os.Getpid()) + "-" + strings.ReplaceAll(t.Name(), "/", "-"), unbound: unbound}
}

func (p *players) caller(c *net.UnixConn) (Caller, bool) {
	a, ok := c.RemoteAddr().(*net.UnixAddr)
	if !ok || a == nil || a.Name == "" || a.Name == "@" {
		return Caller{UID: p.unbound}, true
	}
	rest, ok := strings.CutPrefix(a.Name, "@"+p.prefix+"/")
	if !ok {
		return Caller{}, false
	}
	uid, _, _ := strings.Cut(rest, "/")
	n, err := strconv.ParseInt(uid, 10, 64)
	if err != nil || n < 0 {
		return Caller{}, false
	}
	return Caller{UID: uint32(n)}, true
}

// dial connects to path as the account uid.
func (p *players) dial(path string, uid int) (*net.UnixConn, error) {
	local := &net.UnixAddr{Name: "@" + p.prefix + "/" + strconv.Itoa(uid) + "/" + strconv.FormatInt(p.n.Add(1), 10), Net: "unix"}
	return net.DialUnix("unix", local, &net.UnixAddr{Name: path, Net: "unix"})
}

func (p *players) mustDial(t *testing.T, path string, uid int) *net.UnixConn {
	t.Helper()
	c, err := p.dial(path, uid)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// held is how many connections the server is serving.
func (s *Server) held() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

// Proves the review of phase B (SPEC §10, "Blue's control socket"): one
// account that opens connections, sends nothing and connects again each
// time one is dropped holds at most two places, and the owner of a name,
// calling meanwhile, is answered every time.
func TestOneAccountCannotLockOut(t *testing.T) {
	const owner, attacker = 1001, 1002
	p := newPlayers(t, owner)
	s := listen(t, Config{Caller: p.caller, ReadTimeout: time.Minute})
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); s.Close(); wg.Wait() })
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 512)
			for ctx.Err() == nil {
				c, err := p.dial(s.Path(), attacker)
				if err != nil {
					continue
				}
				// Silent; blocks until the server drops it.
				for {
					if _, err := c.Read(buf); err != nil {
						break
					}
				}
				c.Close()
			}
		}()
	}
	testutil.Eventually(t, within, "the attacker holding places", func() bool { return s.held() >= 2 })
	const calls = 200
	answered := 0
	for range calls {
		cctx, cc := context.WithTimeout(context.Background(), within)
		out, err := Call(cctx, s.Path(), NamesRequest())
		cc()
		if err == nil {
			if _, perr := ParseNames(out); perr == nil {
				answered++
			}
		}
	}
	t.Logf("the owner's calls while one account attacks: %d of %d answered; the attacker holds %d places", answered, calls, s.held())
	if answered != calls {
		t.Fatalf("the owner's calls: %d of %d answered", answered, calls)
	}
}

// Proves the review of phase B (SPEC §10, "Blue's control socket"): the
// counting. Each account holds at most two places, so sixteen places take
// eight accounts (8 x 2 = 16); then a ninth account's caller is closed at
// once with no answer, as a caller beyond the sixteen always was. A third
// caller of one account is told "too many connections" at once, even
// with places free. Root is counted like any other account.
func TestEightAccountsFillSixteen(t *testing.T) {
	p := newPlayers(t, 4242)
	s := listen(t, Config{Caller: p.caller, ReadTimeout: time.Minute})
	// Seven accounts, two each, and root's two: sixteen.
	var first *net.UnixConn
	for a := range 8 {
		uid := 2000 + a
		if a == 7 {
			uid = 0
		}
		for i := range 2 {
			c := p.mustDial(t, s.Path(), uid)
			if a == 0 && i == 0 {
				first = c
			}
		}
	}
	testutil.Eventually(t, within, "sixteen places held", func() bool { return s.held() == 16 })
	// Proves the review of phase B: root's third caller is told at once.
	wantRefusal(t, readAllWithin(t, p.mustDial(t, s.Path(), 0)), ReasonTooManyConns)
	// A ninth account finds no place: closed with no answer.
	if b := readAllWithin(t, p.mustDial(t, s.Path(), 3000)); len(b) != 0 {
		t.Fatalf("a ninth account's caller got %d bytes", len(b))
	}
	if s.held() != 16 {
		t.Fatalf("%d places held", s.held())
	}
	// A place freed is served again, to an account with none.
	first.Close()
	testutil.Eventually(t, within, "a freed place served", func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), within)
		defer cancel()
		out, err := Call(ctx, s.Path(), NamesRequest())
		return err == nil && len(out) > 0
	})
	// Proves the review of phase B: a third caller of one account is told
	// "too many connections" at once while places are free, and Call
	// returns that answer although the server closed before reading.
	s2 := listen(t, Config{Caller: p.caller, ReadTimeout: time.Minute})
	p.mustDial(t, s2.Path(), 2000)
	p.mustDial(t, s2.Path(), 2000)
	testutil.Eventually(t, within, "two places held", func() bool { return s2.held() == 2 })
	wantRefusal(t, readAllWithin(t, p.mustDial(t, s2.Path(), 2000)), ReasonTooManyConns)
	other := &players{prefix: p.prefix, unbound: 2000}
	s3 := listen(t, Config{Caller: other.caller, ReadTimeout: time.Minute})
	p.mustDial(t, s3.Path(), 2000)
	p.mustDial(t, s3.Path(), 2000)
	testutil.Eventually(t, within, "two places held", func() bool { return s3.held() == 2 })
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	out, err := Call(ctx, s3.Path(), NamesRequest())
	if err != nil {
		t.Fatalf("a third call of one account: %v", err)
	}
	wantRefusal(t, out, ReasonTooManyConns)
}

// Proves the review of phase B (SPEC §10): a caller whose account cannot be
// read holds no place beyond the answer that refuses it: it is told
// "caller not admitted" at once, before it sends anything, and however
// many there are, the others are served.
func TestUnreadableCallerHoldsNoPlace(t *testing.T) {
	p := newPlayers(t, 1001)
	s := listen(t, Config{Caller: p.caller, ReadTimeout: time.Minute})
	for range 2 * DefaultMaxConns {
		c := p.mustDial(t, s.Path(), -1)
		wantRefusal(t, readAllWithin(t, c), ReasonNotAdmitted)
	}
	if n := s.held(); n != 0 {
		t.Fatalf("%d places held by callers nobody could name", n)
	}
	if _, err := ParseNames(call(t, s.Path(), NamesRequest())); err != nil {
		t.Fatal(err)
	}
}

// Proves the review of phase B: two callers of one account at once, and
// sixteen in all, unless the configuration says otherwise.
func TestPerAccountDefault(t *testing.T) {
	if DefaultMaxConnsPerAccount != 2 {
		t.Fatalf("callers of one account at once %d; the review's fix says two", DefaultMaxConnsPerAccount)
	}
	p := newPlayers(t, 1001)
	s := listen(t, Config{Caller: p.caller, ReadTimeout: time.Minute, MaxConnsPerAccount: 3})
	for range 3 {
		p.mustDial(t, s.Path(), 2000)
	}
	testutil.Eventually(t, within, "three places held", func() bool { return s.held() == 3 })
	wantRefusal(t, readAllWithin(t, p.mustDial(t, s.Path(), 2000)), ReasonTooManyConns)
}
