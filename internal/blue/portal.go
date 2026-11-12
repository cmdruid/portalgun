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

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// The TLS server's limits (SPEC §11).
const (
	handshakeLimit = 15 * time.Second
	headerLimit    = 15 * time.Second
	idleLimit      = 2 * time.Minute
	maxHeaderBytes = 64 << 10
)

var (
	errNoState      = errors.New("blue: config has no state directory")
	errNoTunnelAddr = errors.New("blue: config has no tunnel address")
	errNoTunnelName = errors.New("blue: config has no tunnel name")
	errAdminKey     = errors.New("blue: admin key is not a P-256 key")
	errNoAuthority  = errors.New("blue: config has no certificate authority directory")
	errRunning      = errors.New("blue: Run has already been called")
	errRefused      = errors.New("blue: server name not served")
)

// portal is the implementation of Blue.
type portal struct {
	cfg  Config
	keys *privateKeys
	pub  Keys
	log  *slog.Logger
	now  func() time.Time

	// newCerts makes the certificate source for Run; newMagic unless a test
	// replaces it.
	newCerts certSourceFactory

	ran atomic.Bool

	// grant is the grant in force, or nil.
	grant atomic.Pointer[grant.Grant]

	mu    sync.Mutex
	certs certSource // while Run runs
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
	return &portal{cfg: cfg, keys: keys, pub: pub, log: lg, now: time.Now, newCerts: newMagic}, nil
}

func (p *portal) dial(ctx context.Context) (net.Conn, error) {
	if p.cfg.DialContext != nil {
		return p.cfg.DialContext(ctx, "tcp", p.cfg.TunnelAddr)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", p.cfg.TunnelAddr)
}

func (p *portal) verifyStatement(statement []byte, redKey signed.PublicKey) error {
	_, err := checkStatement(statement, redKey, p.cfg.AdminKey, p.cfg.TunnelName)
	return err
}

func (p *portal) run(ctx context.Context) error {
	if !p.ran.CompareAndSwap(false, true) {
		return errRunning
	}
	err := p.runOnce(ctx)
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
	p.log.Info("tunnel up")

	ln := newStreamListener()
	certs, err := p.newCerts(p, ln)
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

	fwd := newForwarder()
	h := &handler{p: p, fwd: fwd}
	srv := &http.Server{
		Handler: h,
		TLSConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"h2", "http/1.1"},
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) { return p.configForClient(hello, certs) },
		},
		// The server's handshake limit is the smallest of its read limits,
		// which is ReadHeaderTimeout: ReadTimeout and WriteTimeout are not
		// set, since a body or a response may take as long as it takes.
		ReadHeaderTimeout: headerLimit,
		IdleTimeout:       idleLimit,
		MaxHeaderBytes:    maxHeaderBytes,
		// The server's own log holds what clients sent; it is dropped.
		ErrorLog:    log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = srv.ServeTLS(ln, "", "")
	}()
	go func() {
		defer wg.Done()
		for {
			c, _, err := tb.Accept(ctx)
			if err != nil {
				return
			}
			if !ln.hand(c) {
				return
			}
		}
	}()
	// Stop everything in order: no new streams, no server, no handlers, no
	// connections to services, then the certificate source (deferred above).
	defer func() {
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
		default:
			// A statement sent again, or anything else red may send later,
			// is not acted on in this step.
			p.log.Info("control message ignored", "type", string(m.Type))
		}
	}
}

// applyGrant checks a grant's envelope and, if it passes, puts it in force
// in one step and tells certs which names to keep. A grant that fails is
// ignored and the one in force stays.
func (p *portal) applyGrant(envelope []byte, certs certSource) bool {
	g, err := checkGrant(envelope, p.cfg.AdminKey, p.pub.Portal, p.cfg.TunnelName)
	if err != nil {
		p.log.Warn("grant refused", "reason", err.Error())
		return false
	}
	p.grant.Store(g)
	p.log.Info("grant accepted", "serial", g.Serial)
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
	n, _, ok := gate(hello.ServerName, p.grant.Load())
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
	for _, n := range servedNames(p.grant.Load()) {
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
