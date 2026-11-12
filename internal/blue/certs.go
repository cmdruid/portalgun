package blue

import (
	"context"
	"crypto"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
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
	// expiry returns when the latest certificate in hand for n that is
	// valid now expires, or false if there is none.
	expiry(n names.Name) (time.Time, bool)
	// attempts returns what the source knows of its attempts to obtain or
	// renew n's certificate in this run.
	attempts(n names.Name) certAttempts
	// tunnelUp is called each time a tunnel has come up. The source lives
	// for the whole of Run, across tunnels; the authority's challenge can
	// only reach blue while a tunnel is up.
	tunnelUp()
	// stop ends everything the source started and waits for it.
	stop()
}

// certAttempts is what a certificate source knows of its attempts for one
// name. A source calls portal.certChanged whenever it changes.
type certAttempts struct {
	// last is blue's time when an attempt last began; zero if none has in
	// this run.
	last time.Time
	// failures is how many attempts in a row have failed; a success resets
	// it.
	failures int
	// lastError is the last failure's cause as one of blue's fixed texts
	// (certErrorText), or empty after a success.
	lastError string
}

// The texts a report gives for a failed attempt: blue's own, never the
// authority's or the library's words.
const (
	certErrUnreachable = "the authority could not be reached"
	certErrRefused     = "the authority refused"
	certErrChallenge   = "the challenge failed"
	certErrOther       = "other"
)

// certErrorText is the rule that chooses the fixed text for a failed
// attempt's error: a problem the authority reported about validating the
// challenge, any other problem it reported, a failure to reach it, or
// anything else.
func certErrorText(err error) string {
	var prob acme.Problem
	var probp *acme.Problem
	switch {
	case err == nil:
		return certErrOther
	case errors.Is(err, context.Canceled):
		return certErrOther
	case errors.As(err, &prob):
		return problemText(prob.Type)
	case errors.As(err, &probp) && probp != nil:
		return problemText(probp.Type)
	}
	var ne net.Error
	var ue *url.Error
	if errors.As(err, &ne) || errors.As(err, &ue) {
		return certErrUnreachable
	}
	return certErrOther
}

// problemText is the fixed text for a problem of type t from the authority.
func problemText(t string) string {
	switch t {
	case acme.ProblemTypeConnection, acme.ProblemTypeDNS, acme.ProblemTypeIncorrectResponse,
		acme.ProblemTypeTLS, acme.ProblemTypeUnauthorized, acme.ProblemTypeCAA:
		return certErrChallenge
	}
	return certErrRefused
}

// certSourceFactory makes a portal's certificate source for one Run.
type certSourceFactory func(p *portal) (certSource, error)

// acmeTLS1 is the protocol name of the TLS-ALPN challenge (RFC 8737).
const acmeTLS1 = "acme-tls/1"

// isChallengeHello reports whether a hello is the authority's TLS-ALPN
// validation, by the rule certmagic itself applies: acme-tls/1 and nothing
// else.
func isChallengeHello(hello *tls.ClientHelloInfo) bool {
	return len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == acmeTLS1
}

const certStorageDir = "certificates"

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

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu      sync.Mutex
	managed map[names.Name]context.CancelFunc

	// tried is what the source knows of its attempts for each name, from
	// certmagic's events; changed is told of each change. amu guards tried
	// and is never held while calling certmagic.
	amu     sync.Mutex
	tried   map[names.Name]certAttempts
	changed func()

	// held is the loopback port certmagic is told the challenge is served
	// on. Nothing ever listens there: see newMagic.
	held *heldPort
}

// keySource gives certmagic the portal's one certificate key every time.
type keySource struct{ key crypto.Signer }

func (k keySource) GenerateKey() (crypto.PrivateKey, error) { return k.key, nil }

// newMagic makes the certmagic source. The authority's challenge arrives
// through the tunnel like any other connection, so nothing needs to listen
// for it; but certmagic's TLS-ALPN solver, when it presents a challenge,
// tries to bind ListenHost:AltTLSALPNPort and serves challenges there itself
// if it can (tlsALPNSolver.Present, robustTryListen). If the bind fails
// because the address is in use, it opens nothing and goes on. Blue
// therefore keeps that port taken for as long as the source lives, with a
// socket that is bound and never listens (heldPort): certmagic cannot bind
// it, and nobody can connect to it. If the port cannot be reserved there is
// no source, and so no certificate is asked for.
func newMagic(p *portal) (certSource, error) {
	sd, err := p.cfg.State.Sub(certStorageDir)
	if err != nil {
		return nil, err
	}
	held, err := holdPort()
	if err != nil {
		return nil, err
	}

	m := &magic{
		log:     p.log,
		now:     p.timeNow,
		managed: make(map[names.Name]context.CancelFunc),
		held:    held,
		tried:   make(map[names.Name]certAttempts),
		changed: p.certChanged,
	}
	m.ctx, m.cancel = context.WithCancel(context.Background())

	zl := zapLogger(p.log)
	var cfg *certmagic.Config
	m.cache = certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return cfg, nil },
		Logger:           zl,
	})
	cfg = certmagic.New(m.cache, certmagic.Config{
		Storage:   &certmagic.FileStorage{Path: sd.Path()},
		KeySource: keySource{key: p.keys.cert},
		Logger:    zl,
		OCSP:      certmagic.OCSPConfig{DisableStapling: true},
		Issuers:   []certmagic.Issuer{},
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
	// The events are this source's own handler, never the package-level
	// default's: they are how it learns of attempts and their outcome.
	cfg.OnEvent = m.onEvent
	cfg.ShouldEmitFunc = attemptEvent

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
		AltTLSALPNPort:            held.port,
		Logger:                    zl,
	})
	// As for the config: NewACMEIssuer copies zero fields from DefaultACME.
	iss.Email = ""
	iss.AccountKeyPEM = ""
	iss.ExternalAccount = nil
	if p.keys.accountPEM != nil {
		// The account Setup opened: certmagic looks it up by its key and
		// never makes one of its own (ACMEIssuer.GetAccount). A portal set
		// up by Init alone, without an account key, still lets certmagic
		// make its account on first use.
		iss.AccountKeyPEM = string(p.keys.accountPEM)
	}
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

func (m *magic) expiry(n names.Name) (time.Time, bool) {
	now := m.now()
	var latest time.Time
	found := false
	for _, c := range m.cache.AllMatchingCertificates(n.String()) {
		if c.Leaf != nil && !now.Before(c.Leaf.NotBefore) && now.Before(c.Leaf.NotAfter) {
			if !found || c.Leaf.NotAfter.After(latest) {
				latest, found = c.Leaf.NotAfter, true
			}
		}
	}
	return latest, found
}

// certmagic's events that say an attempt for a name began, succeeded or
// failed. Each carries the name as "identifier"; the renewal events are the
// same three, with "renewal" set.
const (
	eventObtaining = "cert_obtaining"
	eventObtained  = "cert_obtained"
	eventFailed    = "cert_failed"
)

// attemptEvent is the source's ShouldEmitFunc: only the attempt events are
// wanted.
func attemptEvent(event string) bool {
	return event == eventObtaining || event == eventObtained || event == eventFailed
}

// onEvent records an attempt event. It never stops what certmagic is doing:
// it always returns nil. The error certmagic gives with a failure is reduced
// to one of blue's fixed texts; nothing else of the event's data is kept.
func (m *magic) onEvent(_ context.Context, event string, data map[string]any) error {
	if !attemptEvent(event) {
		return nil
	}
	id, _ := data["identifier"].(string)
	n, err := names.Parse(id)
	if err != nil {
		return nil
	}
	m.amu.Lock()
	a := m.tried[n]
	switch event {
	case eventObtaining:
		a.last = m.now()
	case eventObtained:
		a.failures, a.lastError = 0, ""
	case eventFailed:
		a.failures++
		cause, _ := data["error"].(error)
		a.lastError = certErrorText(cause)
	}
	m.tried[n] = a
	m.amu.Unlock()
	if event == eventFailed {
		m.log.Warn("certificate attempt failed", "name", n.String(), "reason", a.lastError)
	}
	m.changed()
	return nil
}

func (m *magic) attempts(n names.Name) certAttempts {
	m.amu.Lock()
	defer m.amu.Unlock()
	return m.tried[n]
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
		m.amu.Lock()
		delete(m.tried, n)
		m.amu.Unlock()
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
			m.changed()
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
	// certmagic's event for the success comes before the certificate is in
	// the cache; a report made now holds its expiry.
	m.changed()
}

// tunnelUp does nothing yet: certmagic keeps its own retry delays.
func (m *magic) tunnelUp() {}

func (m *magic) stop() {
	m.mu.Lock()
	m.cancel()
	m.managed = map[names.Name]context.CancelFunc{}
	m.mu.Unlock()
	m.wg.Wait()
	m.cache.Stop()
	// Last, when nothing of certmagic's is left to try the port.
	m.held.release()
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
