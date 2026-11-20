package red

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/signed"
	statedir "github.com/cmdruid/portalgun/internal/state"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

const (
	defaultPoll = 250 * time.Millisecond
	// sweepEvery is how often the spool is swept of what nobody collected,
	// and sweepAge how old such a thing must be. The sender waits 30 s.
	sweepEvery = time.Minute
	sweepAge   = 5 * time.Minute
	// perTick bounds the files handled between looks at ctx.
	perTick = 64
)

// ServiceConfig is what RunService is started with.
type ServiceConfig struct {
	// State is red's state directory, prepared by Init. Red keeps the file
	// in force there as "pushed" and the one before it as "pushed.prev".
	State *statedir.Dir
	// Spool is the spool directory the locked account writes to (package
	// push). It is made if missing.
	Spool string
	// Listener is where red serves, once a pushed file has been loaded.
	// RunService closes it when it returns.
	Listener net.Listener
	// HTTPListener, if not nil, is where red answers on port 80
	// (ServeRedirect), from the start, whether or not a file has been
	// loaded. RunService closes it when it returns.
	HTTPListener net.Listener
	// DNSAddr is Config.DNSAddr: the one address, "host:port", on which red
	// answers DNS questions for the challenge names under its zone while it
	// serves. Empty means none, and wildcards then get no
	// certificates.
	DNSAddr string
	// Poll is how often the spool is looked at. Default 250 ms.
	Poll time.Duration
	// Tunnel holds the tunnel's timers.
	Tunnel tunnel.Config
	// HelloTimeout is Config.HelloTimeout.
	HelloTimeout time.Duration
	// Log receives fixed lines with no input in them. Nil discards it.
	Log *slog.Logger
	// Clock gives the time for judging a pushed file, for sweeping the
	// spool, for the notes about each machine and for the status document.
	// Nil is the system's.
	Clock clock.Clock
	// StatusEvery is the least time between two writes of one machine's
	// status record, whatever the reason to write. Default one minute.
	StatusEvery time.Duration
}

// RunService runs red's service until ctx ends, and then returns nil. It
// loads the configuration and the tunnel key that Init wrote
// (ErrNotInitialised if they are missing), makes a Red whose tunnel name is
// "tunnel.<zone>", and, if the state holds a file "pushed", loads it. A
// stored file that is missing or no longer loads is not loaded, but red
// holds the statement it can still read from it, or else from
// "pushed.prev", and logs one line saying which (loadStored). A stored
// file is not judged by the rules of time again (it was when it arrived, and
// each machine judges what red hands it), but its grants not signed with its
// statement are left out again (grant.KeepSamePush), and its statement is
// what red holds: a file pushed later must not be older (SPEC §10, "what red
// accepts"). One line is logged if that statement has expired.
//
// It serves on the listener only once a first file has been loaded, from the
// state or from the spool. Every Poll it takes the oldest file from the spool
// (push.Next), one at a time, refuses it "held-differs" if it names another
// statement than the one red holds (push.Replaces), and judges it with grant.OpenPushed and then
// grant.AcceptPushed, by the clock and against the statement it holds. A
// file refused as a whole is answered "refused" with the reason and changes
// nothing. A file accepted is first written to the state (the file in force
// to "pushed.prev", the new one to "pushed") and only then loaded, with
// exactly the grants the judgement kept; then the answer "accepted" lists
// the grants left out. If the state cannot be
// written the answer is "refused" with reason "state" and nothing is loaded.
// A file identical to the one in force changes the state not at all. The
// spool is swept now and then of answers nobody collected.
//
// If HTTPListener is set, red answers port 80 there (ServeRedirect) from the
// start, with the zone of its configuration.
//
// If either listener fails RunService returns that error.
func RunService(ctx context.Context, cfg ServiceConfig) error {
	return runService(ctx, cfg, nil)
}

// RunServiceRelayTest is RunService with the relay's test hook (RelayTest),
// for test worlds only: the test-only programs under test/ and the tests
// that run red's command in their own process. No program's flag, file or
// environment variable reaches it.
func RunServiceRelayTest(ctx context.Context, cfg ServiceConfig, rt *RelayTest) error {
	return runService(ctx, cfg, rt)
}

func runService(ctx context.Context, cfg ServiceConfig, relayTest *RelayTest) error {
	if cfg.State == nil || cfg.Spool == "" || cfg.Listener == nil {
		return errors.New("red: the service needs a state directory, a spool and a listener")
	}
	if cfg.Poll <= 0 {
		cfg.Poll = defaultPoll
	}
	if cfg.Clock == nil {
		cfg.Clock = clock.System()
	}
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	defer cfg.Listener.Close()
	if cfg.HTTPListener != nil {
		defer cfg.HTTPListener.Close()
	}
	if err := push.EnsureSpool(cfg.Spool); err != nil {
		return err
	}

	_, zone, admin, err := readConfig(cfg.State)
	if err != nil {
		return notInitialised(err)
	}
	kd, err := cfg.State.Sub(keysDir)
	if err != nil {
		return err
	}
	key, err := readTunnelKey(kd)
	if err != nil {
		return notInitialised(err)
	}
	own, err := publicOf(key)
	if err != nil {
		return ErrNotInitialised
	}
	tunnelName, err := zoneTunnel(zone)
	if err != nil {
		return ErrNotInitialised
	}
	if cfg.StatusEvery <= 0 {
		cfg.StatusEvery = defaultStatusEvery
	}
	statusDir, err := cfg.State.Sub(statusDirName)
	if err != nil {
		return err
	}
	rec := newRecorder(statusDir, cfg.Clock, cfg.StatusEvery, log)
	r, err := New(Config{
		TunnelName:   tunnelName,
		AdminKey:     admin,
		Key:          key,
		HelloTimeout: cfg.HelloTimeout,
		Tunnel:       cfg.Tunnel,
		Log:          log,
		Clock:        cfg.Clock,
		DNSAddr:      cfg.DNSAddr,
		OnNote:       rec.mark,
		RelayTest:    relayTest,
	})
	if err != nil {
		return err
	}
	rec.r = r

	s := &service{cfg: cfg, log: log, r: r, admin: admin, own: own, rec: rec}
	s.loadStored()
	rec.sync()
	// Whatever the service is doing when it returns, the records are brought
	// up to date once more after the tunnels have ended.
	defer rec.flush(true)

	serveCtx, stopServe := context.WithCancel(ctx)
	defer stopServe()
	serveErr := make(chan error, 1)
	started := false
	start := func() {
		if started {
			return
		}
		started = true
		go func() { serveErr <- r.Serve(serveCtx, cfg.Listener) }()
	}
	if s.loaded {
		start()
	}

	// Port 80 needs only the zone, and is served from the start until the
	// service returns; its CONNECT relay follows the file in force of r,
	// and refuses every request while there is none.
	httpErr := make(chan error, 1)
	if cfg.HTTPListener != nil {
		httpCtx, stopHTTP := context.WithCancel(ctx)
		httpDone := make(chan struct{})
		go func() {
			defer close(httpDone)
			httpErr <- ServeRedirect(httpCtx, cfg.HTTPListener, RedirectConfig{Zone: zone, Log: log, Relay: r})
		}()
		defer func() {
			stopHTTP()
			<-httpDone
		}()
	}

	ticker := time.NewTicker(cfg.Poll)
	defer ticker.Stop()
	lastSweep := cfg.Clock.Elapsed()
	for {
		select {
		case <-ctx.Done():
			stopServe()
			if started {
				<-serveErr
			}
			return nil
		case err := <-serveErr:
			stopServe()
			if ctx.Err() != nil {
				return nil
			}
			log.Error("serving stopped")
			return err
		case err := <-httpErr:
			stopServe()
			if started {
				<-serveErr
			}
			if ctx.Err() != nil {
				return nil
			}
			log.Error("serving port 80 stopped")
			return err
		case <-ticker.C:
		}
		rec.flush(false)
		for i := 0; i < perTick && ctx.Err() == nil; i++ {
			if !s.step() {
				break
			}
			if s.loaded {
				start()
			}
		}
		if now := cfg.Clock.Elapsed(); now-lastSweep >= sweepEvery {
			lastSweep = now
			if err := push.Sweep(cfg.Spool, cfg.Clock.Now().Add(-sweepAge)); err != nil {
				log.Warn("the spool could not be swept")
			}
		}
	}
}

func zoneTunnel(zone names.Name) (names.Name, error) {
	return names.Parse("tunnel." + zone.String())
}

func notInitialised(err error) error {
	if errors.Is(err, ErrNotInitialised) {
		return err
	}
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNotInitialised
	}
	return err
}

type service struct {
	cfg    ServiceConfig
	log    *slog.Logger
	r      *Red
	admin  signed.PublicKey
	own    signed.PublicKey
	loaded bool // a file has been loaded
	rec    *recorder
	// held is what red remembers of the statement of the file in force,
	// which a pushed file's statement is judged against; the zero Accepted
	// while it holds none.
	held grant.Accepted

	spoolBad bool // the last look at the spool failed, and was logged
}

// loadStored loads the file kept in the state, if there is one, without the
// rules of time, and holds its statement.
//
// If the stored file is missing or does not load, red still holds what it
// can (SPEC §10, "what red accepts"): the statement of the stored file, if
// it can be read from what is left of it, else the statement of the file
// before it. It loads neither: a red with no file serves nothing until a
// file is pushed. Only a red with neither statement holds nothing, as a red
// that has been rebuilt does. One line is logged saying which.
func (s *service) loadStored() {
	b, err := s.cfg.State.Read(pushedFile, grant.MaxPushed)
	missing := errors.Is(err, fs.ErrNotExist)
	var p *grant.Pushed
	if err == nil {
		p, err = grant.OpenPushed(b, s.admin, s.own)
	}
	if err == nil {
		grant.KeepSamePush(p)
		err = s.r.LoadJudged(p)
	}
	if err != nil {
		s.holdWhatIsLeft(b, missing)
		return
	}
	s.held = grant.Accepted{Serial: p.Statement.Serial, Hash: grant.Hash(p.StatementPayload)}
	if s.cfg.Clock.Now().Unix() >= p.Statement.Expires {
		s.log.Warn("the stored pushed file's statement has expired; machines will refuse it until a new file is pushed")
	}
	s.loaded = true
}

// holdWhatIsLeft holds the statement of the stored file, whose bytes are
// stored (nil if it could not be read), or else that of the file before it.
// missing says the stored file is not there at all.
func (s *service) holdWhatIsLeft(stored []byte, missing bool) {
	if held, ok := heldOf(stored, s.admin, s.own); ok {
		s.held = held
		s.log.Warn("the stored pushed file does not load; red holds its statement, and serves nothing until a file is pushed")
		return
	}
	prev, err := s.cfg.State.Read(pushedPrev, grant.MaxPushed)
	if err == nil {
		if held, ok := heldOf(prev, s.admin, s.own); ok {
			s.held = held
			s.log.Warn("the stored pushed file does not load; red holds the statement of the file before it, and serves nothing until a file is pushed")
			return
		}
	}
	if missing && errors.Is(err, fs.ErrNotExist) {
		return // a red that has never taken a file
	}
	s.log.Warn("the stored pushed file does not load; red holds no statement, and will accept any file within its thirty days")
}

// heldOf reads the statement from the start of a stored pushed file, which
// may be damaged after it, and returns what red holds of it. The file is
// one red wrote, but it is read as though it were hostile: only the first
// two fields are looked at, in the order red writes them (the format, then
// the statement), and the statement counts only if it verifies under the
// admin's key, parses, and names red's own key. ok is false otherwise.
func heldOf(file []byte, admin, own signed.PublicKey) (grant.Accepted, bool) {
	if len(file) == 0 || len(file) > grant.MaxPushed {
		return grant.Accepted{}, false
	}
	dec := json.NewDecoder(bytes.NewReader(file))
	for _, want := range []json.Token{json.Delim('{'), "format"} {
		if tok, err := dec.Token(); err != nil || tok != want {
			return grant.Accepted{}, false
		}
	}
	if tok, err := dec.Token(); err != nil {
		return grant.Accepted{}, false
	} else if _, isNumber := tok.(float64); !isNumber {
		return grant.Accepted{}, false
	}
	if tok, err := dec.Token(); err != nil || tok != "statement" {
		return grant.Accepted{}, false
	}
	var env json.RawMessage
	if dec.Decode(&env) != nil {
		return grant.Accepted{}, false
	}
	payload, err := signed.Open(signed.Statement, env, admin, grant.MaxStatement)
	if err != nil {
		return grant.Accepted{}, false
	}
	st, err := grant.ParseStatement(payload)
	if err != nil || st.TunnelKey != own.String() {
		return grant.Accepted{}, false
	}
	return grant.Accepted{Serial: st.Serial, Hash: grant.Hash(payload)}, true
}

// step handles the oldest file in the spool, if any, and reports whether
// there was one.
func (s *service) step() bool {
	id, kind, file, ok, err := push.Next(s.cfg.Spool)
	if ok && kind == push.KindStatus {
		s.spoolBad = false
		s.status(id)
		return true
	}
	if !ok {
		if err != nil && !s.spoolBad {
			s.log.Warn("the spool cannot be read")
		}
		s.spoolBad = err != nil
		return false
	}
	s.spoolBad = false
	var a push.Answer
	switch {
	case errors.Is(err, push.ErrFileSize):
		a = push.NewRefused(nil, push.ReasonSize, s.held.Hash)
	case err != nil:
		a = push.NewRefused(nil, push.ReasonBusy, s.held.Hash)
	default:
		expect, pushed, serr := push.SplitPushRequest(file)
		if serr != nil {
			// Only another account's own writing gets here: the locked
			// account writes nothing ParseCommand did not accept.
			a = push.NewRefused(file, push.ReasonSpelling, s.held.Hash)
			break
		}
		a = s.take(expect, pushed)
	}
	b, err := a.Marshal()
	if err != nil { // not reached: every answer built here is valid
		a = push.NewRefused(file, push.ReasonBusy, s.held.Hash)
		b, _ = a.Marshal()
	}
	if err := push.Reply(s.cfg.Spool, id, push.KindPush, b); err != nil {
		s.log.Warn("an answer could not be written to the spool")
	}
	return true
}

// status answers a status request with red's notes. If the document cannot
// be made, which is not expected, no answer is written and the request is
// removed: the sender gives up when its time is out.
func (s *service) status(id string) {
	b, err := s.statusDocument()
	if err != nil {
		s.log.Error("the status document could not be made")
		_ = os.Remove(filepath.Join(s.cfg.Spool, "in", id+".status"))
		return
	}
	if err := push.Reply(s.cfg.Spool, id, push.KindStatus, b); err != nil {
		s.log.Warn("an answer could not be written to the spool")
	}
}

// take judges a file pushed naming expect as what it replaces, and if it is
// accepted writes it to the state and loads it. It returns the answer, whose
// Held is what red holds once the file is handled.
//
// Before any other rule, a push that names another statement than the one
// red holds, or none while red holds one, is refused "held-differs" (SPEC
// §10, "a push says what it replaces"; push.Replaces), and changes nothing.
// "any" passes this rule only: every other still applies.
func (s *service) take(expect string, file []byte) push.Answer {
	if !push.Replaces(expect, s.held.Hash) {
		s.log.Warn("a pushed file was refused", "reason", push.ReasonHeldDiffers)
		return push.NewRefused(file, push.ReasonHeldDiffers, s.held.Hash)
	}
	p, err := grant.OpenPushed(file, s.admin, s.own)
	var held grant.Accepted
	if err == nil {
		held, err = grant.AcceptPushed(p, s.held, s.cfg.Clock.Now().Unix())
	}
	if err != nil {
		a := push.NewAnswer(file, nil, err, s.held.Hash)
		s.log.Warn("a pushed file was refused", "reason", a.Reason)
		return a
	}
	cur, rerr := s.cfg.State.Read(pushedFile, grant.MaxPushed)
	had := rerr == nil
	if rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
		s.log.Error("the file in force could not be read from the state")
		return push.NewRefused(file, push.ReasonState, s.held.Hash)
	}
	if !had || !bytes.Equal(cur, file) {
		if had {
			if err := s.cfg.State.Write(pushedPrev, cur); err != nil {
				s.log.Error("the state could not be written")
				return push.NewRefused(file, push.ReasonState, s.held.Hash)
			}
		}
		if err := s.cfg.State.Write(pushedFile, file); err != nil {
			s.log.Error("the state could not be written")
			return push.NewRefused(file, push.ReasonState, s.held.Hash)
		}
	}
	// Only the grants the judgement kept are put in force.
	if err := s.r.LoadJudged(p); err != nil {
		// Not reached: OpenPushed checked the statement's key. Put the
		// state back.
		if had {
			_ = s.cfg.State.Write(pushedFile, cur)
		} else {
			_ = s.cfg.State.Remove(pushedFile)
		}
		return push.NewRefused(file, push.ReasonStatement, s.held.Hash)
	}
	s.held = held
	s.loaded = true
	s.rec.sync() // restores the records of machines new to the file, removes the rest
	a := push.NewAnswer(file, p, nil, s.held.Hash)
	s.log.Info("a pushed file was accepted", "grants", len(p.Grants), "left_out", len(a.LeftOut))
	return a
}
