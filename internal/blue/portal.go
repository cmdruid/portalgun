package blue

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/sockpath"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

var (
	errNoState      = errors.New("blue: config has no state directory")
	errNoTunnelAddr = errors.New("blue: config has no tunnel address")
	// errTunnelNotAddress: the tunnel's address is a name, which Run never
	// resolves.
	errTunnelNotAddress = errors.New("blue: the gateway's address is not an IP address and port")
	errNoTunnelName     = errors.New("blue: config has no tunnel name")
	errAdminKey         = errors.New("blue: admin key is not a P-256 key")
	errNoAuthority      = errors.New("blue: config has no certificate authority directory")
	errRunning          = errors.New("blue: Run has already been called")
	errRefused          = errors.New("blue: server name not served")
	errMemoryWrite      = errors.New("blue: the memory file in the state directory cannot be written")
)

// machine is the implementation of Blue.
type portal struct {
	cfg  Config
	keys *privateKeys
	pub  Keys
	log  *slog.Logger
	// clock is cfg.Clock, or the machine's. Blue's time is always
	// floor.Now(clock), never the wall clock alone.
	clock clock.Clock

	// newCerts makes the certificate source for Run; newMagic unless a test
	// replaces it.
	newCerts certSourceFactory
	// write replaces a file of the state directory (the memory file, the
	// stored grant, the stored statement); a write to the state directory
	// unless a test replaces it.
	write func(name string, data []byte) error

	ran atomic.Bool
	// unconfined is what Run's start-up self-test found (D-14): the unit
	// does not confine the network, and the machine was set up with
	// --allow-unconfined, so it runs, and every report says so.
	unconfined atomic.Bool
	// relayCreds are the relay's credentials kept for reuse (relayProxy).
	relayCreds relayCreds
	// up is true while the tunnel is set up.
	up atomic.Bool
	// tun is the tunnel now set up, or nil: the one a wildcard's challenge
	// is sent on (challengeSolver).
	tun atomic.Pointer[tunnel.Blue]
	// challenges holds the challenge values sent to red and not yet
	// confirmed.
	challenges challengeWaits

	// grant is the grant last accepted, or nil. It is in force only while
	// blue's time is before its expiry (inForce). It is set only under mu
	// and lmu, with the memory that records it and the endings of the
	// sessions it does not keep (rememberGrant).
	grant atomic.Pointer[grant.Grant]
	// stmt is the statement blue holds on file: the one last accepted, or
	// nil if none was, or its stored copy could not be read at start. It is
	// set only under mu, with the memory that records it.
	stmt atomic.Pointer[grant.Statement]

	// creds is the index of the credentials of the grant last taken up
	// (indexOf), set with grant and accepted.
	creds atomic.Pointer[credIndex]

	// judge is held while a grant or statement is judged and recorded, so
	// that one acceptance or refusal is recorded at a time. It is taken
	// before mu.
	judge sync.Mutex
	// accepted is the grant last accepted, whether or not it is in force by
	// time; after a restart, the stored one whatever its expiry (loadStored).
	// It says which sessions live (link.Store.EndOthers): checked at start,
	// by the periodic pass and, for a new grant, against the new one. Set by
	// newPortal, and then only under judge.
	accepted *grant.Grant

	mu    sync.Mutex
	certs certSource  // while Run runs, across its tunnels
	mem   memory      // what blue remembers, as last written or to be written
	floor grant.Floor // blue's time floor

	// What refuse keeps, guarded by mu, to write and log refusals at most
	// once every RefusalWriteEvery: when a refusal was last written or
	// logged (measured time), whether one ever was, and how many refusals
	// have not been logged since.
	refusalOut       time.Duration
	refusalOutSet    bool
	refusalsUnlogged uint64

	// wmu is held from taking a copy of mem to write until the write is
	// done (and, for an acceptance, taken up), so that writes of the memory
	// file never cross. It is taken after judge and before mu.
	wmu sync.Mutex
	// refusedOnDisk is the count of refusals in the memory file as last
	// written. Guarded by wmu.
	refusedOnDisk uint64
	// unsaved is the grant in force, and unsavedStmt the statement held,
	// while it is not recorded (SPEC §6, "Before phase B is built", item 9,
	// as changed by the owner on 2026-11-14), or nil: mem holds it, as what
	// blue acts on and reports, but every other write of the memory carries
	// the record before it instead (recordable), so that the memory file
	// never names what its envelope's file may not hold. Set and cleared
	// under wmu and mu both, so either is enough to read them.
	unsaved, unsavedStmt *unsavedRecord

	// conns is the current tunnel's registry of browser connections, or
	// nil while there is no tunnel. Guarded by mu.
	conns *browserConns
	// regs holds every registry whose tunnel has not finished ending: the
	// current one, and an earlier one until the last of its connections is
	// closed. Closing a session's connections looks in each. Guarded by mu.
	regs map[*browserConns]struct{}
	// waited, if set by a test, is told each wait before a reconnection.
	waited func(time.Duration)
	// registering, if set by a test, is called by each browser connection's
	// handshake goroutine once its handshake is done and before the
	// connection is recorded in the registry.
	registering atomic.Pointer[func()]
	// admit counts the requests in flight across every tunnel, against
	// MaxRequests.
	admit admission
	// refusedHandshakes counts the handshakes the gate has closed
	// (configForClient): names blue does not serve. Nothing else of them is
	// kept or logged.
	refusedHandshakes atomic.Uint64

	// reportNudge and checkNudge tell the reporting goroutine and the
	// alarm's checks that something changed, and servedNudge the loop that
	// watches the grant's expiry; sending on them never blocks.
	reportNudge chan struct{}
	checkNudge  chan struct{}
	servedNudge chan struct{}
	// alarms holds the lines waiting for cfg.Alarm.
	alarms *alarmQueue

	// amu guards alarmStates, what is kept to decide when to raise each
	// kind of alarm. It is never held while anything else is taken.
	amu         sync.Mutex
	alarmStates map[string]alarmEntry

	// lmu guards links, the record of spent uses and every session of the
	// machine, and linksSaved. It comes after the others in the order judge, wmu, mu,
	// lmu (rmu, below, is never taken with it): while it
	// is held none of the others is taken (blue's time is read before it
	// is), nor a registry's lock (browserConns.mu, which is taken before mu,
	// since a registry reads blue's time under it), and it is never held
	// across a request to a service, a write to a browser or the closing of
	// a connection. The one thing done under it besides the store's own work
	// is the write of the links file, so that one change is saved at a time
	// and a making change is in force only once saved (change).
	lmu   sync.Mutex
	links *link.Store
	// pages holds, by the hash of a link's token, when blue last served
	// the link's confirmation page, on the steady clock of the data path:
	// a confirmation counts only ConfirmAfter after it (pageRead). It is
	// kept in memory alone, and holds only links the grant last taken up
	// lists with a use left (forgetPagesLocked).
	pages map[link.Hash]time.Time
	// linksSaved is the hash of the links as last saved (or read at start),
	// so that a save that would write the same is not made.
	linksSaved [32]byte

	// fmu guards forwards, the forwarded requests in flight of each
	// session, so that ending a session cancels them wherever they are
	// (cancelForwards), and keyForwards, those of keys; both are cancelled
	// when their credential can no longer be used (cutCredentials). It is a
	// leaf: nothing else is taken while it is held, and it is never taken
	// while lmu is.
	fmu         sync.Mutex
	forwards    map[link.ID]map[*forwardHold]struct{}
	keyForwards map[*keyHold]struct{}

	// own is what the rule of a socket's path knows of blue: its own
	// account and directories (sockpath.NewOwn), set once by newPortal.
	own sockpath.Own
	// sockets is what blue last found of each socket path, and the gate of
	// its log lines of refused connections.
	sockets socketState
	// noSessionLog gates the log line of blue's 401 for no credential (a
	// program's flood of them is answered all the same), by name.
	noSessionLog nameLogGate

	// keyBusy counts the requests by key in flight for each name (SPEC §6,
	// K-38: at most MaxKeyRequests), WebSockets opened with a key included.
	keyBusy keyAdmission
}

func newPortal(cfg Config) (*portal, error) {
	if cfg.State == nil {
		return nil, errNoState
	}
	if cfg.TunnelAddr == "" {
		return nil, errNoTunnelAddr
	}
	if cfg.TunnelName.IsZero() {
		return nil, errNoTunnelName
	}
	if cfg.AdminKey.Algorithm() != signed.Statement.Algorithm() || cfg.AdminKey.Algorithm() != signed.Grant.Algorithm() {
		return nil, errAdminKey
	}
	if cfg.Authority.DirectoryURL == "" {
		return nil, errNoAuthority
	}
	keys, err := loadPrivate(cfg.State)
	if err != nil {
		return nil, err
	}
	pub, err := keys.public()
	if err != nil {
		return nil, err
	}
	lg := cfg.Log
	if lg == nil {
		lg = slog.New(slog.DiscardHandler)
	}
	mem, memMissing, err := loadMemory(cfg.State)
	if err != nil {
		return nil, err
	}
	c := cfg.Clock
	if c == nil {
		c = clock.System()
	}
	p := &portal{
		cfg: cfg, keys: keys, pub: pub, log: lg, clock: c, newCerts: newMagic,
		mem: mem, floor: grant.FloorFrom(mem.Floor, c),
		reportNudge: make(chan struct{}, 1),
		checkNudge:  make(chan struct{}, 1),
		servedNudge: make(chan struct{}, 1),
		alarms:      newAlarmQueue(),
		alarmStates: make(map[string]alarmEntry),
		regs:        make(map[*browserConns]struct{}),
		forwards:    make(map[link.ID]map[*forwardHold]struct{}),
		keyForwards: make(map[*keyHold]struct{}),
		pages:       make(map[link.Hash]time.Time),
		own:         sockpath.NewOwn(cfg.OwnUID, cfg.State.Path()),
	}
	p.write = cfg.State.Write
	p.refusedOnDisk = mem.Refused
	if p.mem.StateCreated == 0 {
		// A new state directory: it is set now, written before it is taken
		// up, and kept for ever after.
		next := p.mem
		next.StateCreated = p.floor.Now(c)
		if err := p.persist(next, p.floor); err != nil {
			return nil, errMemoryWrite
		}
		p.mem = next
	}
	p.loadStored()
	if err := p.startLinks(memMissing); err != nil {
		return nil, err
	}
	p.endUnservedLinks()
	p.checkClock()
	return p, nil
}

// timeNow is blue's time with the wall clock's precision: the later of the
// wall clock and the time floor.
func (p *portal) timeNow() time.Time {
	p.mu.Lock()
	r := clock.Read(p.clock)
	floor := p.floor.ValueAt(r)
	p.mu.Unlock()
	if floor > r.Wall.Unix() {
		return time.Unix(floor, 0)
	}
	return r.Wall
}

// dial connects to the gateway, by address only ("Proposed for phase P",
// D-10, D-11): with no DialContext of the configuration's, TunnelAddr must
// be an IP address and port, and no name is ever resolved.
func (p *portal) dial(ctx context.Context) (net.Conn, error) {
	if p.cfg.DialContext != nil {
		return p.cfg.DialContext(ctx, "tcp", p.cfg.TunnelAddr)
	}
	ap, err := netip.ParseAddrPort(p.cfg.TunnelAddr)
	if err != nil {
		return nil, errTunnelNotAddress
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", ap.String())
}

// run is Run. First the start-up self-test (D-14): on a host whose unit
// does not confine the network, a machine set up without
// --allow-unconfined starts nothing and returns ErrUnconfined. Then what
// lives for the whole of it is made here: the certificate source (and with
// it the challenge listener, D-5), the alarm's deliveries and
// checks, the reporting goroutine and the loop that closes connections of
// names no longer served. The grant in force and the memory live in the
// machine itself. Everything that belongs to one tunnel is made and ended by
// serveTunnel, once for each tunnel, inside reconnect.
func (p *portal) run(ctx context.Context) error {
	if !p.ran.CompareAndSwap(false, true) {
		return errRunning
	}
	if !probeNetwork(p.cfg.SendProbe) {
		if !p.cfg.AllowUnconfined {
			p.log.Error("the unit does not confine the network; nothing was started")
			return ErrUnconfined
		}
		p.unconfined.Store(true)
		p.log.Warn("network confinement: not confined; running because the machine was set up with --allow-unconfined")
	} else {
		p.log.Info("network confinement: confined (start-up test)")
	}
	p.log.Info("service started")
	certs, err := p.newCerts(p)
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.certs = certs
	p.mu.Unlock()
	// A grant in force from the state directory (loadStored) is served as
	// soon as a tunnel is up: its certificates are kept across restarts.
	if g := p.inForce(); g != nil {
		certs.set(servedSubjects(g))
	}

	// Every socket path is walked once before anything is served, so that
	// the report has its word from the start. Without /proc/self/fd no
	// socket can be connected to (blue never connects by path): said once.
	if !sockpath.ProcUsable() {
		p.log.Warn("/proc/self/fd cannot be used; no socket destination can be served")
	}
	p.socketsPass()

	actx, stop := context.WithCancel(ctx)
	// tunnels hands each tunnel that comes up to the reporting goroutine.
	tunnels := make(chan *tunnel.Blue, 1)
	var wg sync.WaitGroup
	wg.Go(func() { p.deliverAlarms(actx) })
	wg.Go(func() { p.checkLoop(actx) })
	wg.Go(func() { p.reportLoop(actx, tunnels) })
	wg.Go(func() { p.servedLoop(actx) })
	wg.Go(func() { p.persistLoop(actx) })
	wg.Go(func() { p.linksLoop(actx) })
	wg.Go(func() { p.socketsLoop(actx) })

	p.reconnect(ctx, certs, tunnels)

	stop()
	wg.Wait()
	// The time floor as measured, the refusals not yet written, the links
	// with their sessions' last activity, and a grant or statement not yet
	// recorded reach the disk once more as Run ends.
	p.finalWrite()
	p.finalLinks()
	p.finalRecord()
	// Last, the certificate source, when nothing is left to ask it.
	p.mu.Lock()
	p.certs = nil
	p.mu.Unlock()
	certs.stop()
	return nil
}

// serveTunnel serves one tunnel until it ends, and ends everything that
// belonged to it: its stream listener, its TLS and HTTP server, the
// handlers' requests and connections to services, and the registry of its
// browser connections. Every browser connection is a stream of the tunnel,
// so none outlives it. It returns true if red said the tunnel was displaced;
// blue then closes it itself.
//
// The HTTP server, its handler and its forwarder are made for each tunnel
// rather than once for the whole Run: a server, once closed, cannot serve
// again, and ending them with the tunnel is what ends the tunnel's requests
// and closes their connections to services, with no bookkeeping of which
// tunnel a connection came from. What they cost to make is small beside a
// reconnection.
func (p *portal) serveTunnel(ctx context.Context, tb *tunnel.Blue, certs certSource, tunnels chan *tunnel.Blue) bool {
	defer tb.Close()
	p.up.Store(true)
	defer p.up.Store(false)
	p.tun.Store(tb)
	defer p.tun.CompareAndSwap(tb, nil)
	p.log.Info("tunnel up")
	certs.tunnelUp()
	// The reporting goroutine reports on this tunnel at once. It takes each
	// tunnel only after the one before has ended; an earlier tunnel it has
	// not taken yet is ended, and is replaced. Only this goroutine sends.
	select {
	case <-tunnels:
	default:
	}
	tunnels <- tb

	reg := newBrowserConns()
	p.mu.Lock()
	p.conns = reg
	p.regs[reg] = struct{}{}
	p.mu.Unlock()
	// Runs after everything below has ended, the tunnel's connections with
	// it: until then a session ended elsewhere still closes what it has
	// open here (closeSessions).
	defer func() {
		p.mu.Lock()
		p.conns = nil
		delete(p.regs, reg)
		p.mu.Unlock()
	}()

	ln := newStreamListener()
	lim := p.cfg.limits()
	// The data path's limits are kept by the network's deadlines, which run
	// on the machine's clock; so they are measured on it too, not on
	// Config.Clock, which only blue's rules about grants read.
	fwd := newForwarder(p.log, lim, time.Now, machineAfter)
	fwd.socketRefused = p.socketRefused
	fwd.entryOf = p.logEntry
	fwd.sockets = p.socketDialer()
	fwd.portRecord = p.recordPort
	if p.cfg.AllowPorts {
		// Only a machine set up with --allow-ports has a dialer for ports
		// ("Proposed for phase P", D-4).
		fwd.ports = dialLoopback
	}
	h := &handler{p: p, fwd: fwd, conns: reg}
	configFor := func(hello *tls.ClientHelloInfo) (*tls.Config, error) { return p.configForClient(hello, certs) }
	srv := &http.Server{
		Handler: h,
		// OPTIONS * is a request like any other, judged by blue's order of
		// checks and its limits. The server would otherwise answer it
		// itself, outside the handler: a 200 on a restricted portal, nothing
		// forwarded on an open one, and its body read with no limit of time.
		DisableGeneralOptionsHandler: true,
		// Blue completes each handshake itself, within HandshakeLimit
		// (handshake), and hands the server finished TLS connections. This
		// configuration is never used for a handshake: a TLS configuration
		// that offers h2 is how Serve is told to speak HTTP/2 on the
		// connections whose handshake chose it.
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}},
		// The server would bound a handshake by the smallest of its read
		// limits, here ReadHeaderTimeout; its own handshake call finds the
		// handshake done. ReadTimeout and WriteTimeout are not set, since a
		// body or a response may take as long as it takes.
		ReadHeaderTimeout: lim.header,
		IdleTimeout:       lim.idle,
		MaxHeaderBytes:    lim.maxHeaderBytes,
		HTTP2:             http2Config(lim),
		// The server's own log holds what clients sent; it is dropped.
		ErrorLog:    log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context { return ctx },
		ConnContext: func(cctx context.Context, c net.Conn) context.Context {
			if tc, ok := c.(*tls.Conn); ok {
				return context.WithValue(cctx, connKey{}, tc)
			}
			return cctx
		},
		// The registry follows the server's connections: one it closes is
		// forgotten; one it gives up to a WebSocket stays until the handler
		// that took it returns (handler.ServeHTTP).
		ConnState: func(c net.Conn, s http.ConnState) {
			tc, ok := c.(*tls.Conn)
			if !ok {
				return
			}
			switch s {
			case http.StateClosed:
				reg.remove(tc)
			case http.StateHijacked:
				reg.hijack(tc)
			}
		},
	}
	var wg sync.WaitGroup
	wg.Go(func() { _ = srv.Serve(ln) })
	wg.Go(func() {
		var handshakes sync.WaitGroup
		defer handshakes.Wait()
		for {
			c, _, err := tb.Accept(ctx)
			if err != nil {
				return
			}
			handshakes.Go(func() {
				tc, ok := handshake(ctx, c, configFor, lim, time.Now)
				if !ok {
					return
				}
				// The connection is recorded under its name before the
				// server has it, as the grant in force serves the name at
				// the moment of recording, read under the registry's lock
				// (browserConns); if it no longer does, the connection is
				// closed at once.
				n, err := names.FromHandshake(tc.ConnectionState().ServerName)
				if hook := p.registering.Load(); hook != nil {
					(*hook)()
				}
				if err != nil || !reg.add(tc, n, p.currentView) {
					closeNow(tc)
					return
				}
				if !ln.hand(tc) {
					reg.remove(tc)
				}
			})
		}
	})
	// Stop everything in order: no new streams, no server, no handlers, no
	// connections to services.
	defer func() {
		_ = tb.Close()
		_ = ln.Close()
		_ = srv.Close()
		wg.Wait()
		h.closeAndWait()
	}()

	for {
		m, err := tb.Receive(ctx)
		if err != nil {
			if ctx.Err() == nil {
				p.log.Warn("tunnel ended")
			}
			return false
		}
		switch m.Type {
		case tunnel.TypeGrant:
			p.applyGrant(m.Envelope, certs)
		case tunnel.TypeStatement:
			// The admin signs a new statement with every push, and red
			// sends it on. It is judged as the one in the handshake was,
			// against the key red proved then; one that fails is refused
			// and counted, and the tunnel and the statement held stay.
			_ = p.verifyStatement(m.Envelope, tb.RedKey())
		case tunnel.TypeChallengeServed:
			// Red's word that its responder answers with a value: the wait
			// for it, if blue has one, ends. The value is not logged.
			p.challenges.served(m.Value)
		case tunnel.TypeDisplaced:
			// Believed only as far as this: the tunnel ends, and the next
			// attempt waits the longest delay (reconnect).
			p.log.Warn("tunnel displaced: red says another tunnel from this machine's key replaced it")
			return true
		default:
			p.log.Info("control message ignored", "type", string(m.Type))
		}
	}
}

// applyGrant judges a grant's envelope and, if it is accepted, recorded or
// not (acceptGrant), puts it in force in one step, closes the connections of names it no
// longer serves as they were served, and tells certs which names to keep. A grant that
// fails is ignored and the one in force stays.
func (p *portal) applyGrant(envelope []byte, certs certSource) bool {
	g, changed := p.acceptGrant(envelope)
	if g == nil {
		return false
	}
	if !changed {
		// The grant in force again: there is nothing to do.
		return true
	}
	// Its socket paths are walked now, for the report it brings.
	p.socketsPass()
	p.sweepConns()
	p.cutCredentials()
	p.nudgeServed()
	if certs != nil {
		certs.set(servedSubjects(g))
	}
	return true
}

// configForClient is the gate at the handshake: the hello's server name must
// be a valid name that the grant in force serves; otherwise the handshake
// ends without a certificate, and with nothing written (handshake). A hello
// that passes gets the name's certificate, offering HTTP/2 and HTTP/1.1, or,
// if it is the authority's, the challenge certificate.
func (p *portal) configForClient(hello *tls.ClientHelloInfo, certs certSource) (*tls.Config, error) {
	n, _, s, ok := gate(hello.ServerName, p.currentView())
	if !ok {
		p.refusedHandshakes.Add(1)
		return nil, errRefused
	}
	get := func(h *tls.ClientHelloInfo) (*tls.Certificate, error) { return certs.certificate(h, n, s) }
	if isChallengeHello(hello) {
		return &tls.Config{
			MinVersion:     tls.VersionTLS12,
			NextProtos:     []string{acmeTLS1},
			GetCertificate: get,
		}, nil
	}
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"h2", "http/1.1"},
		GetCertificate: get,
	}, nil
}

func (p *portal) serving() []names.Name {
	p.mu.Lock()
	certs := p.certs
	p.mu.Unlock()
	if certs == nil {
		return nil
	}
	v := p.currentView()
	var out []names.Name
	for _, n := range servedNames(v.g) {
		d, ok := v.lookup(n)
		if !ok {
			continue
		}
		if s, ok := subjectOf(v.g, d.e); ok && certs.has(s) {
			out = append(out, n)
		}
	}
	slices.SortFunc(out, func(a, b names.Name) int {
		switch {
		case a.String() < b.String():
			return -1
		case a.String() > b.String():
			return 1
		}
		return 0
	})
	return out
}
