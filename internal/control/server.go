package control

import (
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The defaults of Config (SPEC §10).
const (
	DefaultReadTimeout  = 5 * time.Second
	DefaultWriteTimeout = 5 * time.Second
	DefaultMaxConns     = 16
	// DefaultMaxConnsPerAccount is how many callers of one account are
	// served at once (review of phase B): sixteen places then take eight
	// accounts to fill.
	DefaultMaxConnsPerAccount = 2
)

// The errors of Listen. None holds the socket's path.
var (
	// ErrInUse: something answers on the socket's path, or it belongs to
	// someone this process cannot reach: another service is running.
	ErrInUse = errors.New("control: another service answers on the control socket")
	// ErrNotSocket: the path holds something other than a socket, which is
	// never removed.
	ErrNotSocket = errors.New("control: the control socket's path holds something that is not a socket")
	// ErrConfig: the configuration lacks a path or a handler.
	ErrConfig = errors.New("control: config has no socket path or no handler")
	// ErrExposedDir: other accounts can write the socket's directory.
	ErrExposedDir = errors.New("control: other accounts can write the control socket's directory")
	// ErrListen: the socket could not be made.
	ErrListen = errors.New("control: the control socket could not be made")
)

// Handler answers an accepted request. Its answer is sent as it is if it is
// at most MaxAnswer bytes; nil, or a longer answer, is sent as the refusal
// ReasonNoAnswer. The caller is who the kernel says sent it.
type Handler func(Caller, Request) []byte

// Caller is the account that sent a request, as the kernel reports it.
type Caller struct {
	// UID is the caller's account number.
	UID uint32
}

// CallerFunc names the account at the other end of a connection. It
// reports false if it cannot; such a caller is refused.
type CallerFunc func(*net.UnixConn) (Caller, bool)

// Config says how the socket is served.
type Config struct {
	// Path is the socket's path.
	Path string
	// Handler answers accepted requests.
	Handler Handler
	// Caller names each caller. Nil means the kernel (SO_PEERCRED), which
	// is the only source in ordinary use; a test may replace it to play
	// other accounts in one process.
	Caller CallerFunc
	// ReadTimeout is how long a caller has to send its whole request;
	// DefaultReadTimeout if 0.
	ReadTimeout time.Duration
	// WriteTimeout is how long a caller has to take the answer;
	// DefaultWriteTimeout if 0.
	WriteTimeout time.Duration
	// MaxConns is how many callers are served at once; DefaultMaxConns if
	// 0. A caller beyond them is closed at once.
	MaxConns int
	// MaxConnsPerAccount is how many callers of one account number are
	// served at once; DefaultMaxConnsPerAccount if 0. Root and the
	// service's own account are counted like any other. A caller beyond
	// them is told ReasonTooManyConns at once and closed.
	MaxConnsPerAccount int
	// Log receives the server's own account of what it did. Nil discards
	// it. It never holds what a caller sent.
	Log *slog.Logger
}

// Server serves the control socket until Close.
type Server struct {
	cfg  Config
	ln   *net.UnixListener
	info os.FileInfo // the socket file as made, to remove only our own
	log  *slog.Logger

	slots chan struct{}
	wg    sync.WaitGroup

	mu     sync.Mutex
	closed bool
	conns  map[*net.UnixConn]struct{}
	// perUID counts the callers served for each account number.
	perUID map[uint32]int
	// done is closed by Close, to end a wait between two accepts.
	done chan struct{}
}

// Listen makes the socket at cfg.Path and starts serving it.
//
// The socket admits root, the service's own account and the members of the
// service's own group, and nobody else, not even for a moment, whatever
// the process's umask (SPEC §6, "Before phase B is built", item 1): it is
// bound inside a new directory of mode 0700 beside cfg.Path, which no other
// account can enter, set to mode 0660 there, and only then renamed to
// cfg.Path, without replacing anything (RENAME_NOREPLACE). Connecting to a
// Unix socket needs write permission on the file, and the file, made by
// the service, has the service's group, so the file's mode is the gate.
// Each caller's account number is then read from the kernel (SO_PEERCRED,
// or cfg.Caller) when it is accepted, before anything is read from it, and
// handed to the handler. A caller whose account cannot be read is refused
// at once (ReasonNotAdmitted), and so is a caller whose account already
// has cfg.MaxConnsPerAccount callers served (ReasonTooManyConns); neither
// holds a place. At most cfg.MaxConns are served in all; a caller beyond
// them is closed at once with no answer.
//
// If cfg.Path already holds a socket on which nothing answers, left by an
// earlier run, it is removed. A socket that answers, or that this process
// cannot connect to, means another service is running: ErrInUse. Anything
// else at the path is left alone: ErrNotSocket. A directory that other
// accounts can write, without the sticky bit, is refused: ErrExposedDir.
func Listen(cfg Config) (*Server, error) {
	if cfg.Path == "" || cfg.Handler == nil {
		return nil, ErrConfig
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = DefaultReadTimeout
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = DefaultWriteTimeout
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = DefaultMaxConns
	}
	if cfg.MaxConnsPerAccount <= 0 {
		cfg.MaxConnsPerAccount = DefaultMaxConnsPerAccount
	}
	if cfg.Caller == nil {
		cfg.Caller = PeerCaller
	}
	lg := cfg.Log
	if lg == nil {
		lg = slog.New(slog.DiscardHandler)
	}
	path, err := filepath.Abs(cfg.Path)
	if err != nil {
		return nil, ErrListen
	}
	// Another account that can write the socket's directory could put a
	// socket of its own in the service's place, for callers to talk to.
	// Refuse such a directory, unless its sticky bit keeps others from
	// replacing what is ours.
	parent, err := os.Stat(filepath.Dir(path))
	if err != nil || !parent.IsDir() {
		return nil, ErrListen
	}
	if parent.Mode().Perm()&0o022 != 0 && parent.Mode()&fs.ModeSticky == 0 {
		return nil, ErrExposedDir
	}
	if err := clearStale(path); err != nil {
		return nil, err
	}

	tmpDir, err := os.MkdirTemp(filepath.Dir(path), ".control-")
	if err != nil {
		return nil, ErrListen
	}
	defer os.RemoveAll(tmpDir)
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		return nil, ErrListen
	}
	tmp := filepath.Join(tmpDir, "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: tmp, Net: "unix"})
	if err != nil {
		return nil, ErrListen
	}
	// The listener's own clean-up would remove the temporary name, which is
	// gone after the rename; Close removes the real one instead.
	ln.SetUnlinkOnClose(false)
	fail := func(e error) (*Server, error) {
		_ = ln.Close()
		return nil, e
	}
	if err := os.Chmod(tmp, SocketMode); err != nil {
		return fail(ErrListen)
	}
	if err := unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, path, unix.RENAME_NOREPLACE); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return fail(ErrInUse)
		}
		return fail(ErrListen)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&fs.ModeSocket == 0 {
		return fail(ErrListen)
	}

	s := &Server{
		cfg:    cfg,
		ln:     ln,
		info:   info,
		log:    lg,
		slots:  make(chan struct{}, cfg.MaxConns),
		conns:  make(map[*net.UnixConn]struct{}),
		perUID: make(map[uint32]int),
		done:   make(chan struct{}),
	}
	s.cfg.Path = path
	s.wg.Add(1)
	go s.accept()
	return s, nil
}

// clearStale removes a socket at path on which nothing answers.
func clearStale(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return ErrListen
	}
	if info.Mode()&fs.ModeSocket == 0 {
		return ErrNotSocket
	}
	c, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		_ = c.Close()
		return ErrInUse
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		// Not ours to reach (permission denied) or not answering in time:
		// treat it as another service's.
		return ErrInUse
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return ErrListen
	}
	return nil
}

// Path returns the socket's absolute path.
func (s *Server) Path() string { return s.cfg.Path }

// The wait after an accept that failed: it starts at acceptBackoffMin and
// doubles, up to acceptBackoffMax, while accepts keep failing.
const (
	acceptBackoffMin = 5 * time.Millisecond
	acceptBackoffMax = time.Second
)

// accept takes callers until Close. An accept that fails for any reason but
// the listener's closing (a shortage of file descriptors, EMFILE or ENFILE;
// a caller gone before it was taken, ECONNABORTED; and the like) is tried
// again after a short wait, as red's accept loop and net/http do: a brief
// shortage must not leave the service running with a dead control socket.
// The first failure of a run of them is logged once.
func (s *Server) accept() {
	defer s.wg.Done()
	var backoff time.Duration
	for {
		c, err := s.ln.AcceptUnix()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return
			}
			if backoff == 0 {
				s.log.Warn("control socket could not accept a caller; trying again")
			}
			backoff = min(max(2*backoff, acceptBackoffMin), acceptBackoffMax)
			t := time.NewTimer(backoff)
			select {
			case <-t.C:
			case <-s.done:
				t.Stop()
				return
			}
			continue
		}
		backoff = 0
		// The kernel's account of the caller is fixed when it connects; it
		// is read before anything is read from the connection, and nothing
		// in the request can change it. A caller whose account cannot be
		// read, or whose account has its most callers served, is told at
		// once and holds no place.
		caller, admitted := s.cfg.Caller(c)
		if !admitted {
			s.refuseNow(c, ReasonNotAdmitted)
			continue
		}
		switch s.take(c, caller.UID) {
		case placeClosed:
			_ = c.Close()
			return
		case placeAccountFull:
			s.refuseNow(c, ReasonTooManyConns)
			continue
		case placeFull:
			// Every place is taken: this caller is closed at once.
			_ = c.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.release(c, caller.UID)
			s.serve(c, caller)
		}()
	}
}

// The outcomes of take.
const (
	placeTaken = iota
	placeClosed
	placeAccountFull
	placeFull
)

// take gives c a place, counted for the account uid: none if the server is
// closed, if uid has MaxConnsPerAccount places, or if all MaxConns are
// taken.
func (s *Server) take(c *net.UnixConn, uid uint32) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return placeClosed
	}
	if s.perUID[uid] >= s.cfg.MaxConnsPerAccount {
		return placeAccountFull
	}
	select {
	case s.slots <- struct{}{}:
	default:
		return placeFull
	}
	s.perUID[uid]++
	s.conns[c] = struct{}{}
	return placeTaken
}

// release gives back the place that take gave c, and closes c.
func (s *Server) release(c *net.UnixConn, uid uint32) {
	s.mu.Lock()
	delete(s.conns, c)
	if s.perUID[uid]--; s.perUID[uid] <= 0 {
		delete(s.perUID, uid)
	}
	<-s.slots
	s.mu.Unlock()
	_ = c.Close()
}

// refuseWait bounds the write of an answer that refuses a caller at once,
// in the loop that accepts: a refusal of a few dozen bytes on a connection
// just made fits in the socket's buffer, so it does not wait in practice.
const refuseWait = 100 * time.Millisecond

// refuseNow answers c with the refusal reason without reading from it, and
// closes it.
func (s *Server) refuseNow(c *net.UnixConn, reason string) {
	if err := c.SetWriteDeadline(time.Now().Add(refuseWait)); err == nil {
		_, _ = c.Write(refusalBytes(reason))
	}
	_ = c.Close()
}

// serve reads one request of caller, sends one answer, and closes the
// connection.
func (s *Server) serve(c *net.UnixConn, caller Caller) {
	if err := c.SetReadDeadline(time.Now().Add(s.cfg.ReadTimeout)); err != nil {
		return
	}
	req, err := io.ReadAll(io.LimitReader(c, MaxRequest+1))
	if err != nil {
		// Not finished in time, or the connection failed: dropped without
		// an answer.
		return
	}
	if len(req) > MaxRequest {
		s.answer(c, refusalBytes(ReasonTooLarge))
		return
	}
	r, err := ParseRequest(req)
	if err != nil {
		s.answer(c, refusalBytes(ReasonNotUnderstood))
		return
	}
	out := s.cfg.Handler(caller, r)
	if out == nil || len(out) > MaxAnswer {
		out = refusalBytes(ReasonNoAnswer)
	}
	s.answer(c, out)
}

func (s *Server) answer(c *net.UnixConn, b []byte) {
	if err := c.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout)); err != nil {
		return
	}
	_, _ = c.Write(b)
	_ = c.CloseWrite()
}

// SocketMode is the socket file's mode: read and write for the service's
// account and its group, nothing for others.
const SocketMode = 0o660

// PeerCaller is the kernel's account of the caller at the other end of c
// (SO_PEERCRED): the account that connected, whatever the caller says.
func PeerCaller(c *net.UnixConn) (Caller, bool) {
	raw, err := c.SyscallConn()
	if err != nil {
		return Caller{}, false
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || cerr != nil || cred == nil {
		return Caller{}, false
	}
	return Caller{UID: cred.Uid}, true
}

// Close stops accepting, closes every connection, waits for the handlers,
// and removes the socket file if it is still the one Listen made.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.done)
	err := s.ln.Close()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	if info, lerr := os.Lstat(s.cfg.Path); lerr == nil && os.SameFile(info, s.info) {
		_ = os.Remove(s.cfg.Path)
	}
	return err
}
