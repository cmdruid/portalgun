package blue

import (
	"context"
	"crypto"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/cmdruid/portalgun/internal/names"
)

// certSource keeps the certificates for the names blue serves and answers
// the authority's TLS-ALPN challenges. Run uses certmagic (newMagic); tests
// that need certificates without an authority give the portal another source
// through portal.newCerts.
type certSource interface {
	// certificate answers a hello that has passed the gate, for the checked
	// name n: the challenge certificate if the hello is the authority's
	// (it offers acme-tls/1 alone), and otherwise n's certificate.
	certificate(hello *tls.ClientHelloInfo, n names.Name) (*tls.Certificate, error)
	// set makes want the names to keep certificates for: it starts obtaining
	// or loading those it does not keep yet, and stops keeping the others.
	set(want []names.Name)
	// has reports whether a certificate for n is in hand and not expired.
	has(n names.Name) bool
	// stop ends everything the source started and waits for it.
	stop()
}

// certSourceFactory makes a portal's certificate source for one Run. in is
// the TLS server's listener, which the source may hand connections to.
type certSourceFactory func(p *portal, in *streamListener) (certSource, error)

// acmeTLS1 is the protocol name of the TLS-ALPN challenge (RFC 8737).
const acmeTLS1 = "acme-tls/1"

// isChallengeHello reports whether a hello is the authority's TLS-ALPN
// validation, by the rule certmagic itself applies: acme-tls/1 and nothing
// else.
func isChallengeHello(hello *tls.ClientHelloInfo) bool {
	return len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == acmeTLS1
}

const (
	certStorageDir = "certificates"
	// maxChallengeConns bounds the connections open at once from the
	// loopback challenge port, which any local user can reach.
	maxChallengeConns = 8
)

var (
	errNoCertificate = errors.New("blue: no certificate in hand for this name")
	errNotChallenge  = errors.New("blue: no challenge for this name")
)

// magic is the certmagic certificate source. Everything in it is its own:
// its cache, config, issuer and storage, none of certmagic's package-level
// defaults.
type magic struct {
	cache *certmagic.Cache
	cfg   *certmagic.Config
	log   *slog.Logger
	now   func() time.Time
	in    *streamListener

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu      sync.Mutex
	managed map[names.Name]context.CancelFunc

	// The loopback challenge port: see openPort.
	port      int
	portMu    sync.Mutex
	ln        net.Listener
	obtaining int
	stopped   bool
	slots     chan struct{}
}

// keySource gives certmagic the portal's one certificate key every time.
type keySource struct{ key crypto.Signer }

func (k keySource) GenerateKey() (crypto.PrivateKey, error) { return k.key, nil }

func newMagic(p *portal, in *streamListener) (certSource, error) {
	sd, err := p.cfg.State.Sub(certStorageDir)
	if err != nil {
		return nil, err
	}
	// Choose the loopback port certmagic is told the challenge is served
	// on. The port is held only while a certificate is being obtained.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := probe.Addr().(*net.TCPAddr).Port
	if err := probe.Close(); err != nil {
		return nil, err
	}

	m := &magic{
		log:     p.log,
		now:     p.timeNow,
		in:      in,
		managed: make(map[names.Name]context.CancelFunc),
		port:    port,
		slots:   make(chan struct{}, maxChallengeConns),
	}
	m.ctx, m.cancel = context.WithCancel(context.Background())

	zl := zapLogger(p.log)
	var cfg *certmagic.Config
	m.cache = certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return cfg, nil },
		Logger:           zl,
	})
	cfg = certmagic.New(m.cache, certmagic.Config{
		Storage:        &certmagic.FileStorage{Path: sd.Path()},
		KeySource:      keySource{key: p.keys.cert},
		Logger:         zl,
		OCSP:           certmagic.OCSPConfig{DisableStapling: true},
		Issuers:        []certmagic.Issuer{},
		OnEvent:        m.onEvent,
		ShouldEmitFunc: m.shouldEmit,
	})
	// certmagic.New fills every zero field from its package-level Default;
	// put back the ones that would change behaviour, so that nothing set
	// there by other code reaches this portal.
	cfg.OnDemand = nil
	cfg.MustStaple = false
	cfg.DefaultServerName = ""
	cfg.FallbackServerName = ""
	cfg.LocalCache = nil
	cfg.ReusePrivateKeys = false
	cfg.SubjectTransformer = nil
	cfg.CertSelection = nil

	a := p.cfg.Authority
	iss := certmagic.NewACMEIssuer(cfg, certmagic.ACMEIssuer{
		CA:                        a.DirectoryURL,
		TestCA:                    a.DirectoryURL,
		Agreed:                    true,
		Profile:                   a.Profile,
		TrustedRoots:              a.Roots,
		DisableHTTPChallenge:      true,
		DisableDistributedSolvers: true,
		ListenHost:                "127.0.0.1",
		AltTLSALPNPort:            port,
		Logger:                    zl,
	})
	// As for the config: NewACMEIssuer copies zero fields from DefaultACME.
	iss.Email = ""
	iss.AccountKeyPEM = ""
	iss.ExternalAccount = nil
	iss.DNS01Solver = nil
	iss.NewAccountFunc = nil
	iss.DisableTLSALPNChallenge = false
	iss.NotBefore, iss.NotAfter = 0, 0
	cfg.Issuers = []certmagic.Issuer{iss}
	m.cfg = cfg
	return m, nil
}

func (m *magic) certificate(hello *tls.ClientHelloInfo, n names.Name) (*tls.Certificate, error) {
	// certmagic looks challenges and certificates up by the hello's server
	// name; give it the checked name instead of what the client sent.
	h := *hello
	h.ServerName = n.String()
	if isChallengeHello(hello) {
		c, err := m.cfg.GetCertificate(&h)
		if err != nil || c == nil {
			return nil, errNotChallenge
		}
		return c, nil
	}
	if !m.has(n) {
		return nil, errNoCertificate
	}
	c, err := m.cfg.GetCertificate(&h)
	if err != nil || c == nil || c.Leaf == nil || !validAt(c, m.now()) {
		return nil, errNoCertificate
	}
	return c, nil
}

func validAt(c *tls.Certificate, now time.Time) bool {
	return c.Leaf != nil && !now.Before(c.Leaf.NotBefore) && now.Before(c.Leaf.NotAfter)
}

func (m *magic) has(n names.Name) bool {
	now := m.now()
	for _, c := range m.cache.AllMatchingCertificates(n.String()) {
		if c.Leaf != nil && !now.Before(c.Leaf.NotBefore) && now.Before(c.Leaf.NotAfter) {
			return true
		}
	}
	return false
}

func (m *magic) set(want []names.Name) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx.Err() != nil {
		return
	}
	keep := make(map[names.Name]bool, len(want))
	for _, n := range want {
		keep[n] = true
		if _, ok := m.managed[n]; ok {
			continue
		}
		ctx, cancel := context.WithCancel(m.ctx)
		m.managed[n] = cancel
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			m.manage(ctx, n)
		}()
	}
	for n, cancel := range m.managed {
		if keep[n] {
			continue
		}
		cancel()
		delete(m.managed, n)
		// Stop the cache's maintenance from renewing it.
		m.cache.RemoveManaged([]certmagic.SubjectIssuer{{Subject: n.String()}})
		m.log.Info("certificate no longer kept", "name", n.String())
	}
}

// manage loads n's certificate from storage, renewing it first if it is due,
// or obtains one. It uses only certmagic's non-interactive calls, which never
// read standard input, and retries with certmagic's own delays until ctx
// ends. Once the certificate is cached, the cache's maintenance renews it.
func (m *magic) manage(ctx context.Context, n names.Name) {
	name := n.String()
	cert, err := m.cfg.CacheManagedCertificate(ctx, name)
	if err == nil {
		if !cert.NeedsRenewal(m.cfg) {
			m.log.Info("certificate loaded", "name", name)
			return
		}
		if err := m.cfg.RenewCertAsync(ctx, name, false); err != nil {
			if ctx.Err() == nil {
				m.log.Warn("certificate not renewed", "name", name)
			}
			return
		}
		if ctx.Err() != nil {
			return
		}
		m.cache.Remove([]string{cert.Hash()})
	} else {
		if err := m.cfg.ObtainCertAsync(ctx, name); err != nil {
			if ctx.Err() == nil {
				// The error holds what the authority said; it is not logged.
				m.log.Warn("certificate not obtained", "name", name)
			}
			return
		}
		if ctx.Err() != nil {
			return
		}
	}
	if _, err := m.cfg.CacheManagedCertificate(ctx, name); err != nil {
		m.log.Warn("certificate obtained but not loaded", "name", name)
		return
	}
	m.log.Info("certificate obtained", "name", name)
}

func (m *magic) stop() {
	m.mu.Lock()
	m.cancel()
	m.managed = map[names.Name]context.CancelFunc{}
	m.mu.Unlock()
	m.portMu.Lock()
	m.stopped = true
	if m.ln != nil {
		_ = m.ln.Close()
		m.ln = nil
	}
	m.portMu.Unlock()
	m.wg.Wait()
	m.cache.Stop()
}

// The challenge port.
//
// certmagic's TLS-ALPN solver, when it presents a challenge, makes sure
// something is listening on ListenHost:AltTLSALPNPort: it tries to bind that
// address, and if it can, serves challenges there itself (robustTryListen,
// tlsALPNSolver.Present). If the bind fails because the port is taken and a
// connection to it succeeds, it assumes the challenge is answered elsewhere
// and opens nothing. The authority's connection in fact arrives through the
// tunnel, so blue holds the loopback port itself while a certificate is
// being obtained, from certmagic's cert_obtaining event to cert_obtained or
// cert_failed. Any local user can connect to it, so its connections are
// handed to the same TLS server as the tunnel's streams, under the same
// rules, at most maxChallengeConns at once.

func (m *magic) shouldEmit(event string) bool {
	switch event {
	case "cert_obtaining", "cert_obtained", "cert_failed":
		return true
	}
	return false
}

func (m *magic) onEvent(_ context.Context, event string, _ map[string]any) error {
	switch event {
	case "cert_obtaining":
		m.openPort()
	case "cert_obtained", "cert_failed":
		m.releasePort()
	}
	return nil
}

func (m *magic) openPort() {
	m.portMu.Lock()
	defer m.portMu.Unlock()
	m.obtaining++
	if m.ln != nil || m.stopped {
		return
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(m.port)))
	if err != nil {
		// Someone else holds the port. certmagic will connect to it, find
		// it answering, and go on; the challenge still arrives through the
		// tunnel. Nothing is lost but that connection.
		m.log.Warn("loopback challenge port is taken")
		return
	}
	m.ln = ln
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.serveLoopback(ln)
	}()
}

func (m *magic) releasePort() {
	m.portMu.Lock()
	defer m.portMu.Unlock()
	if m.obtaining > 0 {
		m.obtaining--
	}
	if m.obtaining == 0 && m.ln != nil {
		_ = m.ln.Close()
		m.ln = nil
	}
}

func (m *magic) serveLoopback(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case m.slots <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		m.in.hand(&slotConn{Conn: c, release: func() { <-m.slots }})
	}
}

// slotConn gives back its slot when it is closed.
type slotConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *slotConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

// zapLogger gives certmagic a logger that writes nothing of its own:
// entries at warning level and above become one fixed line in blue's log,
// with certmagic's message and fields dropped, since they hold names, remote
// addresses and what the authority said. Nothing goes to standard error.
func zapLogger(log *slog.Logger) *zap.Logger {
	return zap.New(warnCore{log: log}, zap.ErrorOutput(zapcore.AddSync(discardWriter{})))
}

type warnCore struct{ log *slog.Logger }

func (c warnCore) Enabled(l zapcore.Level) bool      { return l >= zapcore.WarnLevel }
func (c warnCore) With([]zapcore.Field) zapcore.Core { return c }
func (c warnCore) Sync() error                       { return nil }

func (c warnCore) Check(e zapcore.Entry, ce *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if c.Enabled(e.Level) {
		return ce.AddCore(e, c)
	}
	return ce
}

func (c warnCore) Write(e zapcore.Entry, _ []zapcore.Field) error {
	c.log.Warn("certificate library reported a problem", "level", e.Level.String())
	return nil
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }
