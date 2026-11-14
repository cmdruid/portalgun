package blue

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/sockpath"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// slowKernel plays the kernel's answers about a connection whose two ends
// are the inodes 5 (blue's) and 9 (the service's, owner's), each taking
// take of the clock ft: a question whose limit is at least take is
// answered, and the clock moves by take; any other runs out its limit and
// fails as the real question does (an error wrapping
// os.ErrDeadlineExceeded). A take of -1 never answers. limits keeps the
// limit of each question.
type slowKernel struct {
	ft     *fakeTime
	take   time.Duration
	owner  uint32
	limits []time.Duration
	// waits is how many first questions are answered "not accepted yet".
	waits int
}

func (k *slowKernel) ask(ino uint32, limit time.Duration) (UnixSocket, error) {
	k.limits = append(k.limits, limit)
	if k.take < 0 || k.take > limit {
		k.ft.at = k.ft.at.Add(limit)
		return UnixSocket{}, &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}
	}
	k.ft.at = k.ft.at.Add(k.take)
	if ino == 5 {
		if k.waits > 0 {
			k.waits--
			return UnixSocket{Inode: 5, State: TCPEstablished, HasPeer: true}, nil
		}
		return UnixSocket{Inode: 5, State: TCPEstablished, Peer: 9, HasPeer: true}, nil
	}
	return UnixSocket{Inode: 9, State: TCPEstablished, Peer: 5, HasPeer: true, UID: k.owner, HasUID: true}, nil
}

// slowDialer is a socketDialer on the clock ft whose file passes and whose
// connection is c, its end of inode 5, with the kernel k.
func slowDialer(ft *fakeTime, c net.Conn, k *slowKernel) socketDialer {
	const gid = 4000
	return socketDialer{
		path: "/run/pgs",
		dir:  func() *socketDir { return &socketDir{ok: true, gid: gid} },
		lstat: func(string) (sockpath.Facts, error) {
			return sockpath.Facts{Type: sockpath.Socket, UID: k.owner, GID: gid, Perm: 0o660}, nil
		},
		dial:       func(context.Context, string) (net.Conn, error) { return c, nil },
		inode:      func(net.Conn) (uint32, bool) { return 5, true },
		unixPeerOf: k.ask,
		now:        ft.now, after: ft.after,
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [review: a slow kernel answer]
// the question about a Unix socket may take what is left of the
// connection's whole wait, not a tenth of a second: an answer that takes
// 300 ms passes; one that never comes refuses, with its own reason, when
// the wait ends, and the whole is bounded as before; nothing is written.
func TestSocketDialerSlowKernel(t *testing.T) {
	const owner = 1001
	t0 := time.Unix(1e9, 0)
	// bound is the longest one connection may be judged: the wait, and one
	// question's floor after it.
	bound := peerAcceptWait + peerAskLimit
	for _, tc := range []struct {
		what   string
		take   time.Duration
		waits  int
		why    string
		limits []time.Duration // nil: not checked
	}{
		// Proves SPEC §6 ("Proposed for phase K"): an answer that takes 300 ms is waited for and the connection passes.
		{"300 ms", 300 * time.Millisecond, 0, "", []time.Duration{peerAcceptWait, peerAcceptWait - 300*time.Millisecond}},
		// Proves SPEC §6 ("Proposed for phase K"): an answer that never comes refuses when the wait ends, as a slow kernel.
		{"never", -1, 0, ownedReasonKernelSlow, []time.Duration{peerAcceptWait}},
		// Proves SPEC §6 ("Proposed for phase K"): a question asked as the wait ends still has a tenth of a second.
		{"990 ms", 990 * time.Millisecond, 0, ownedReasonKernelSlow, []time.Duration{peerAcceptWait, peerAskLimit}},
		// Proves SPEC §6 ("Proposed for phase K"): after waiting for acceptance, a slow answer has only what is left.
		{"waited, then 300 ms", 300 * time.Millisecond, 3, ownedReasonKernelSlow, nil},
	} {
		ft := &fakeTime{at: t0}
		c := &fakeConn{}
		k := &slowKernel{ft: ft, take: tc.take, owner: owner, waits: tc.waits}
		got, why := slowDialer(ft, c, k).open(context.Background(), "svc", owner, true)
		if why != tc.why || (got != nil) != (tc.why == "") {
			t.Errorf("%s: %v %q; want %q", tc.what, got != nil, why, tc.why)
		}
		if tc.limits != nil && !equalDurations(k.limits, tc.limits) {
			t.Errorf("%s: limits %v; want %v", tc.what, k.limits, tc.limits)
		}
		if took := ft.at.Sub(t0); took > bound {
			t.Errorf("%s: judged for %v, more than %v", tc.what, took, bound)
		}
		if c.written != 0 || c.closed != (tc.why != "") {
			t.Errorf("%s: %d bytes written, closed %v", tc.what, c.written, c.closed)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [review: a slow kernel answer]
// each question about a Unix socket may take all that is left of the wait,
// and never less than a tenth of a second.
func TestUnixAskLimit(t *testing.T) {
	for _, tc := range []struct{ left, want time.Duration }{
		{peerAcceptWait, peerAcceptWait},
		{300 * time.Millisecond, 300 * time.Millisecond},
		{peerAskLimit, peerAskLimit},
		{time.Millisecond, peerAskLimit},
		{0, peerAskLimit},
		{-time.Second, peerAskLimit},
	} {
		if got := unixAskLimit(tc.left); got != tc.want {
			t.Errorf("%v left: %v; want %v", tc.left, got, tc.want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [review: a slow kernel answer]
// a question that ran out of time is told apart from one that failed
// otherwise.
func TestQuestionFailed(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{errPeerGone, ownedReasonGone},
		{errPeerSlow, ownedReasonKernelSlow},
		{os.ErrDeadlineExceeded, ownedReasonKernelSlow},
		{&net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}, ownedReasonKernelSlow},
		{errPeerAsk, ownedReasonUnasked},
		{errUnixAnswer, ownedReasonUnasked},
		{errors.New("any"), ownedReasonUnasked},
	} {
		if got := questionFailed(tc.err); got != tc.want {
			t.Errorf("%v: %q; want %q", tc.err, got, tc.want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [review: a slow kernel answer]
// each reason of a refusal raises its alarm: a kernel too slow to answer
// about a socket raises "kernel slow", never "owner unknown".
func TestRefusalAlarm(t *testing.T) {
	for _, tc := range []struct {
		reason, kind, word string
		byName             bool
	}{
		{ownedReasonNotYours, alarmOwner, ownerWordTaken, true},
		{sockReasonNotYours, alarmOwner, ownerWordTaken, true},
		{ownedReasonUnasked, alarmOwner, ownerWordUnknown, false},
		{sockReasonDir, alarmOwner, ownerWordUnknown, false},
		{sockReasonUnread, alarmOwner, ownerWordUnknown, false},
		{ownedReasonKernelSlow, alarmKernel, kernelSlow, false},
		{ownedReasonUnaccepted, "", "", false},
		{ownedReasonClosed, "", "", false},
		{ownedReasonGone, "", "", false},
		{ownedReasonDeferred, "", "", false},
		{sockReasonOpenToOthers, "", "", false},
	} {
		kind, word, byName := refusalAlarm(tc.reason)
		if kind != tc.kind || word != tc.word || byName != tc.byName {
			t.Errorf("%q: %q %q %v; want %q %q %v", tc.reason, kind, word, byName, tc.kind, tc.word, tc.byName)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [review: a slow kernel answer]
// the refusals for a slow kernel are logged at most once a second, with the
// count of those held back.
func TestLogGate(t *testing.T) {
	var g logGate
	t0 := time.Unix(1e9, 0)
	for _, tc := range []struct {
		at       time.Duration
		due      bool
		unlogged uint64
	}{
		{0, true, 0},
		{10 * time.Millisecond, false, 0},
		{999 * time.Millisecond, false, 0},
		{time.Second, true, 2},
		{time.Second, false, 0},
		{3 * time.Second, true, 1},
	} {
		due, n := g.due(t0.Add(tc.at))
		if due != tc.due || n != tc.unlogged {
			t.Errorf("at %v: %v %d; want %v %d", tc.at, due, n, tc.due, tc.unlogged)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [review: a slow kernel answer]
// against this machine's kernel, an answer not read within its limit is
// errPeerSlow.
func TestKernelUnixPeerSlow(t *testing.T) {
	ask := kernelUnixPeer(time.Now)
	if _, err := ask(1, peerAskLimit); errors.Is(err, errPeerAsk) {
		t.Skipf("the kernel cannot be asked here: %v", err)
	}
	if _, err := ask(1, -time.Second); !errors.Is(err, errPeerSlow) {
		t.Fatalf("a limit already passed: %v; want errPeerSlow", err)
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [review: a slow kernel answer]
// through blue, a request to a socket whose kernel answers in 300 ms is
// served; one whose kernel never answers is refused 502 with nothing sent,
// logged with its reason, and raises "kernel slow", not "owner unknown".
func TestSlowKernelThroughBlue(t *testing.T) {
	w := startKeys(t)
	k := w.newKey(t, keySock, 0, "").Key
	real := kernelUnixPeer(time.Now)

	// The real kernel's answer, given only to a question allowed 300 ms.
	slow := func(ino uint32, limit time.Duration) (UnixSocket, error) {
		if limit < 300*time.Millisecond {
			return UnixSocket{}, os.ErrDeadlineExceeded
		}
		return real(ino, limit)
	}
	w.unixPeer.Store(&slow)
	resp, _ := w.rawAnswer(t, keySock, request("GET", keySock, "/"+k+sockRoute, ""), "GET")
	if resp.StatusCode != http.StatusOK || w.sockSvc.count() != 1 {
		t.Fatalf("an answer in 300 ms: %d, %d requests", resp.StatusCode, w.sockSvc.count())
	}

	never := func(uint32, time.Duration) (UnixSocket, error) {
		return UnixSocket{}, &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}
	}
	w.unixPeer.Store(&never)
	resp, body := w.rawAnswer(t, keySock, request("GET", keySock, "/"+k+sockRoute, ""), "GET")
	if resp.StatusCode != http.StatusBadGateway || body != bodyBadGateway || w.sockSvc.count() != 1 {
		t.Fatalf("no answer: %d %q, %d requests", resp.StatusCode, body, w.sockSvc.count())
	}
	if !logged(w.log, "the kernel did not say in time who accepted its connection", "name="+keySock, ownedReasonKernelSlow) {
		t.Fatalf("the reason is not logged: %q", w.log.all())
	}
	testutil.Eventually(t, within, "kernel slow raised", func() bool {
		return raised(w.log, alarmKernel, kernelSlow) == 1
	})
	if n := raised(w.log, alarmOwner, ownerWordUnknown); n != 0 {
		t.Fatalf("owner unknown raised %d times", n)
	}
	for _, l := range w.log.all() {
		if strings.Contains(l, k) {
			t.Fatal("the key reached the log")
		}
	}
}
