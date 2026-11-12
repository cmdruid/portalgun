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
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

var (
	errNoState      = errors.New("blue: config has no state directory")
	errNoTunnelAddr = errors.New("blue: config has no tunnel address")
	errNoTunnelName = errors.New("blue: config has no tunnel name")
	errAdminKey     = errors.New("blue: admin key is not a P-256 key")
	errNoAuthority  = errors.New("blue: config has no certificate authority directory")
	errRunning      = errors.New("blue: Run has already been called")
	errRefused      = errors.New("blue: server name not served")
	errMemoryWrite  = errors.New("blue: the memory file in the state directory cannot be written")
)

// portal is the implementation of Blue.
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
	// write replaces the memory file; a write to the state directory unless
	// a test replaces it.
	write func([]byte) error

	ran atomic.Bool
	// up is true while the tunnel is set up.
	up atomic.Bool

	// grant is the grant last accepted, or nil. It is in force only while
	// blue's time is before its expiry (inForce).
	grant atomic.Pointer[grant.Grant]

	// judge is held while a grant or statement is judged and recorded, so
	// that one acceptance or refusal is recorded at a time. It is taken
	// before mu.
	judge sync.Mutex

	mu    sync.Mutex
	certs certSource  // while Run runs
	mem   memory      // what blue remembers, as last written or to be written
	floor grant.Floor // blue's time floor

	// wmu is held from taking a copy of mem to write until the write is
	// done (and, for an acceptance, taken up), so that writes of the memory
	// file never cross. It is taken after judge and before mu.
	wmu sync.Mutex

	// reportNudge and checkNudge tell the reporting goroutine and the
	// alarm's checks that something changed; sending on them never blocks.
	reportNudge chan struct{}
	checkNudge  chan struct{}
	// alarmQ holds the lines waiting for cfg.Alarm.
	alarmQ chan string

	// amu guards alarmStates, what is kept to decide when to raise each
	// kind of alarm. It is never held while anything else is taken.
	amu         sync.Mutex
	alarmStates map[string]alarmEntry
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
	mem, err := readMemory(cfg.State)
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
		alarmQ:      make(chan string, alarmQueue),
		alarmStates: make(map[string]alarmEntry),
	}
	p.write = func(data []byte) error { return cfg.State.Write(memoryFile, data) }
	if p.mem.StateCreated == 0 {
		// A new state directory, or one whose memory was written before
		// blue kept this: it is set now, written before it is taken up, and
		// kept for ever after.
		next := p.mem
		next.StateCreated = p.floor.Now(c)
		if err := p.save(next); err != nil {
			return nil, errMemoryWrite
		}
		p.mem = next
	}
	p.checkClock()
	return p, nil
}

// timeNow is blue's time with the wall clock's precision: the later of the
// wall clock and the time floor.
func (p *portal) timeNow() time.Time {
	wall := p.clock.Now()
	p.mu.Lock()
	floor := p.floor.Value(p.clock)
	p.mu.Unlock()
	if floor > wall.Unix() {
		return time.Unix(floor, 0)
	}
	return wall
}

func (p *portal) dial(ctx context.Context) (net.Conn, error) {
	if p.cfg.DialContext != nil {
		return p.cfg.DialContext(ctx, "tcp", p.cfg.TunnelAddr)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", p.cfg.TunnelAddr)
}

func (p *portal) run(ctx context.Context) error {
	if !p.ran.CompareAndSwap(false, true) {
		return errRunning
	}
	// The alarm's deliveries and its checks run for as long as Run does,
	// whether or not the tunnel is up.
	actx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		p.deliverAlarms(actx)
	}()
	go func() {
		defer wg.Done()
		p.checkLoop(actx)
	}()
	err := p.runOnce(ctx)
	stop()
	wg.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func (p *portal) runOnce(ctx context.Context) error {
	conn, err := p.dial(ctx)
	if err != nil {
		return err
	}
	id, err := tunnel.NewIdentity(p.keys.portal)
	if err != nil {
		_ = conn.Close()
		return err
	}
	tb, err := tunnel.Dial(ctx, conn, p.cfg.TunnelName.String(), id, []int{grant.Format}, p.verifyStatement, p.cfg.Tunnel)
	if err != nil {
		p.log.Warn("tunnel not set up")
		return err
	}
	defer tb.Close()
	p.up.Store(true)
	defer p.up.Store(false)
	p.log.Info("tunnel up")

	ln := newStreamListener()
	certs, err := p.newCerts(p)
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.certs = certs
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.certs = nil
		p.mu.Unlock()
		certs.stop()
	}()

	lim := p.cfg.limits()
	// The data path's limits are kept by the network's deadlines, which run
	// on the machine's clock; so they are measured on it too, not on
	// Config.Clock, which only blue's rules about grants read.
	fwd := newForwarder(p.log, lim, time.Now)
	h := &handler{p: p, fwd: fwd}
	hsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"h2", "http/1.1"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) { return p.configForClient(hello, certs) },
	}
	srv := &http.Server{
		Handler: h,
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
		// The server's own log holds what clients sent; it is dropped.
		ErrorLog:    log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	rctx, stopReports := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		_ = srv.Serve(ln)
	}()
	go func() {
		// The one goroutine that sends reports; the hello went first, in
		// tunnel.Dial.
		defer wg.Done()
		p.reportLoop(rctx, tb)
	}()
	go func() {
		defer wg.Done()
		var handshakes sync.WaitGroup
		defer handshakes.Wait()
		for {
			c, _, err := tb.Accept(ctx)
			if err != nil {
				return
			}
			handshakes.Add(1)
			go func() {
				defer handshakes.Done()
				if tc, ok := handshake(ctx, c, hsConfig, lim.handshake, time.Now); ok {
					ln.hand(tc)
				}
			}()
		}
	}()
	// Stop everything in order: no new streams, no server, no handlers, no
	// connections to services, then the certificate source (deferred above).
	defer func() {
		stopReports()
		_ = tb.Close()
		_ = ln.Close()
		_ = srv.Close()
		wg.Wait()
		h.closeAndWait()
		fwd.close()
	}()

	for {
		m, err := tb.Receive(ctx)
		if err != nil {
			if ctx.Err() == nil {
				p.log.Warn("tunnel ended")
			}
			return err
		}
		switch m.Type {
		case tunnel.TypeGrant:
			p.applyGrant(m.Envelope, certs)
		case tunnel.TypeStatement:
			// The admin signs a new statement with every push, and red
			// sends it on. It is judged as the one in the handshake was,
			// against the key red proved then; one that fails is refused
			// and counted, and the tunnel and the statement held stay.
			if p.verifyStatement(m.Envelope, tb.RedKey()) == nil {
				p.nudgeReport()
			}
		default:
			p.log.Info("control message ignored", "type", string(m.Type))
		}
	}
}

// applyGrant judges a grant's envelope and, if it is accepted and recorded,
// puts it in force in one step and tells certs which names to keep. A grant
// that fails is ignored and the one in force stays.
func (p *portal) applyGrant(envelope []byte, certs certSource) bool {
	g := p.acceptGrant(envelope)
	if g == nil {
		return false
	}
	for i := range g.Entries {
		e := &g.Entries[i]
		if servedInThisStep(e) {
			continue
		}
		if e.Kind == grant.KindRandom {
			p.log.Info("entry not served in this step", "kind", string(e.Kind), "names", len(e.Names))
			continue
		}
		p.log.Info("entry not served in this step", "kind", string(e.Kind), "mode", string(e.Mode), "name", e.Name)
	}
	if certs != nil {
		certs.set(servedNames(g))
	}
	return true
}

// configForClient is the gate at the handshake: the hello's server name must
// be a valid name that the grant in force serves; otherwise the handshake
// ends without a certificate. A hello that passes gets the name's
// certificate, offering HTTP/2 and HTTP/1.1, or, if it is the authority's,
// the challenge certificate.
func (p *portal) configForClient(hello *tls.ClientHelloInfo, certs certSource) (*tls.Config, error) {
	n, _, ok := gate(hello.ServerName, p.inForce())
	if !ok {
		return nil, errRefused
	}
	get := func(h *tls.ClientHelloInfo) (*tls.Certificate, error) { return certs.certificate(h, n) }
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
	var out []names.Name
	for _, n := range servedNames(p.inForce()) {
		if certs.has(n) {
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
