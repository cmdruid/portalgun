package blue

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/cmdruid/portalgun/internal/names"
)

// certSource keeps the certificates for the names blue serves and answers
// the authority's TLS-ALPN challenges. Run uses certmagic (newMagic); tests
// that need certificates without an authority give the machine another source
// through machine.newCerts.
type certSource interface {
	// certificate answers a hello that has passed the gate, for the checked
	// name n, which the certificate of s serves: the challenge certificate
	// if the hello is the authority's (it offers acme-tls/1 alone) and s is
	// n's own, and otherwise the certificate of s.
	certificate(hello *tls.ClientHelloInfo, n names.Name, s certSubject) (*tls.Certificate, error)
	// set makes want the certificates to keep: it starts obtaining or
	// loading those it does not keep yet, and stops keeping the others.
	set(want []certSubject)
	// has reports whether a certificate for s is in hand and not expired.
	has(s certSubject) bool
	// expiry returns when the latest certificate in hand for s that is
	// valid now expires, or false if there is none.
	expiry(s certSubject) (time.Time, bool)
	// attempts returns what the source knows of its attempts to obtain or
	// renew the certificate of s in this run.
	attempts(s certSubject) certAttempts
	// tunnelUp is called each time a tunnel has come up. The source lives
	// for the whole of Run, across tunnels; the authority's challenge can
	// only reach blue while a tunnel is up.
	tunnelUp()
	// tick is called by the machine's check loop, every Config.AlarmEvery and
	// whenever something nudges it, for the rules that depend on time
	// passing.
	tick()
	// stop ends everything the source started and waits for it.
	stop()
}

// certAttempts is what a certificate source knows of its attempts for one
// certificate. A source calls machine.certChanged whenever it changes.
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
	// certErrNoAccount is no attempt at all: the grant names, for the
	// wildcard's certificate, an account blue does not hold
	// (chooseWildcardIssuer).
	certErrNoAccount = "the grant names a certificate account blue does not hold"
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
	// The library flattens some errors to text (certmagic v0.25.6, its
	// account lookup): a request that got no answer from the authority,
	// such as one the gateway's relay refused or could not carry ("403
	// Forbidden", "407 Proxy Authentication Required", "429 Too Many
	// Requests", "502 Bad Gateway"), is then known only by the ACME
	// client's own words for a request that did not complete. The relay's
	// words never reach the text: Go's transport keeps only the status.
	if strings.Contains(err.Error(), acmeNoAnswer) {
		return certErrUnreachable
	}
	return certErrOther
}

// acmeNoAnswer is what the ACME client (acmez v3.1.7, acme/http.go) puts
// before the error of a request that got no answer.
const acmeNoAnswer = "performing request: "

// problemText is the fixed text for a problem of type t from the authority.
func problemText(t string) string {
	switch t {
	case acme.ProblemTypeConnection, acme.ProblemTypeDNS, acme.ProblemTypeIncorrectResponse,
		acme.ProblemTypeTLS, acme.ProblemTypeUnauthorized, acme.ProblemTypeCAA:
		return certErrChallenge
	}
	return certErrRefused
}

// certSourceFactory makes a machine's certificate source for one Run.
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
	errNoConfig      = errors.New("blue: no configuration renews a certificate with these names")
	// errWildcardAuthority: the second authority Run was given does not
	// match the second account in the state directory.
	// errNoAccountKey: the state directory holds no certificate account key.
	errNoAccountKey      = errors.New("blue: no certificate account key; run setup")
	errWildcardAuthority = errors.New("blue: the second certificate authority given is not the one the state directory's second account was opened at")
)

// magic is the certmagic certificate source. Everything in it is its own:
// its cache, configs, issuers and storage, none of certmagic's package-level
// defaults. One cache, one storage and one certificate key serve every
// configuration: cfg, whose issuer's only challenge is TLS-ALPN, for a
// name's own certificate, and dnsCfg, whose issuer's only challenge is DNS,
// solved through the tunnel (challengeSolver), for the wildcard's; both
// under the machine's first account, at the first authority. If the state
// directory holds a second account (SetupWildcard), wildCfg is a third:
// DNS like dnsCfg, but at the second authority under the second account,
// for the wildcard's certificate when the grant names that account
// (chooseWildcardIssuer).
type magic struct {
	cache  *certmagic.Cache
	cfg    *certmagic.Config
	dnsCfg *certmagic.Config
	// wildCfg is nil if blue holds no second account.
	wildCfg *certmagic.Config
	// first and second are the accounts' addresses; second is "" if blue
	// holds no second account.
	first, second string
	// issuer returns the account the grant last accepted names for the
	// wildcard certificate s (issuerNamed): its wildcard issuer for the
	// machine's wildcard, a wildcard portal's own for that portal's.
	issuer func(s certSubject) string
	log    *slog.Logger
	now    func() time.Time

	// ctx ends when the source stops; wg counts the goroutines it starts
	// besides the jobs (cacheRenewed).
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// mu orders set, cacheRenewed and stop; jobs runs a job for each name
	// kept.
	mu   sync.Mutex
	jobs *certJobs

	// tried is what the source knows of its attempts for each name, from
	// certmagic's events; changed is told of each change. amu guards tried
	// and is never held while calling certmagic.
	amu     sync.Mutex
	tried   map[certSubject]certAttempts
	changed func()
	// choices is, for each wildcard certificate set last kept, what the
	// issuer the grant set last took names for it chose; guarded by amu.
	choices map[certSubject]issuerChoice

	// chal is the descriptor certmagic's TLS-ALPN solver is given in place
	// of a port (D-5): see newMagic.
	chal *challengeListener
	// listenHost is the issuers' ListenHost, "fd/<n>" for chal.
	listenHost string
}

// keySource gives certmagic the machine's one certificate key every time.
type keySource struct{ key crypto.Signer }

func (k keySource) GenerateKey() (crypto.PrivateKey, error) { return k.key, nil }

// newMagic makes the certmagic source. The authority's challenge arrives
// through the tunnel like any other connection, so nothing needs to listen
// for it; but certmagic's TLS-ALPN solver, when it presents a challenge,
// serves challenges itself on ListenHost:AltTLSALPNPort (tlsALPNSolver.
// Present, robustTryListen). Given ListenHost "fd/<n>", it takes descriptor
// n as its listener instead of binding or dialling anything ("Proposed for
// phase P", D-5). Blue gives it an AF_UNIX listener whose path is already
// unlinked (challengeListener), which nobody can reach, holds it for as
// long as the source lives, and checks that it listens before any issuer
// is made (ErrChallengeListener): the library panics on one that does not.
// If it cannot be made there is no source, and so no certificate is asked
// for.
//
// Every request of the issuers goes through the gateway's relay
// (relayProxy, D-12).
func newMagic(p *portal) (certSource, error) {
	if len(p.keys.accountPEM) == 0 {
		return nil, errNoAccountKey
	}
	// The second authority must be the one the second account was opened
	// at: Run is given both, or neither.
	second := p.keys.wildcard
	switch {
	case second == nil && p.cfg.WildcardAuthority.DirectoryURL != "":
		return nil, errWildcardAuthority
	case second != nil && p.cfg.WildcardAuthority.DirectoryURL != second.rec.Authority:
		return nil, errWildcardAuthority
	case second != nil && sameStorage(second.rec.Authority, p.cfg.Authority.DirectoryURL):
		// The two authorities' certificates would share their files.
		return nil, errWildcardAuthority
	}
	sd, err := p.cfg.State.Sub(certStorageDir)
	if err != nil {
		return nil, err
	}
	chal, err := openChallengeListener(p.cfg.State.Path())
	if err != nil {
		return nil, err
	}
	host, err := chal.listenHost()
	if err != nil {
		chal.close()
		return nil, err
	}

	times := p.cfg.certTimes()
	m := &magic{
		log:        p.log,
		now:        p.timeNow,
		chal:       chal,
		listenHost: host,
		tried:      make(map[certSubject]certAttempts),
		changed:    p.certChanged,
	}
	m.ctx, m.cancel = context.WithCancel(context.Background())
	m.jobs = newCertJobs(times, p.clock.Elapsed, p.log)
	m.jobs.look = m.look
	m.jobs.work = m.manage

	zl := zapLogger(p.log)
	// The cache's maintenance looks for certificates to renew every
	// checkEvery (SPEC §5: hourly) and renews each by the rules of
	// certNeedsRenewal: when the authority's renewal information says, or
	// when renewWhenLeft of its life is left, or in the library's own
	// emergency windows. It reckons all of this by the machine's clock. It
	// renews each certificate with the configuration configForCert chooses.
	m.cache = certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert:   m.configForCert,
		RenewCheckInterval: times.checkEvery,
		Logger:             zl,
	})
	storage := &certmagic.FileStorage{Path: sd.Path()}
	m.cfg = m.newConfig(p, storage, times, zl, nil, p.cfg.Authority, p.keys.accountPEM)
	m.dnsCfg = m.newConfig(p, storage, times, zl, challengeSolver{p: p}, p.cfg.Authority, p.keys.accountPEM)
	m.first = p.keys.accountAddress
	if second != nil {
		// The same solver and certificate key as dnsCfg; the second
		// authority and account.
		m.wildCfg = m.newConfig(p, storage, times, zl, challengeSolver{p: p}, p.cfg.WildcardAuthority, second.pem)
		m.second = second.rec.Account
	}
	m.issuer = func(s certSubject) string { return issuerNamed(p.grant.Load(), s) }
	return m, nil
}

// newConfig makes one of the source's configurations on its cache and
// storage, with an issuer for the account whose key is accountPEM at the
// authority a. With solver nil the issuer's only challenge is TLS-ALPN;
// otherwise it is DNS, solved by solver.
func (m *magic) newConfig(p *portal, storage certmagic.Storage, times certTimes, zl *zap.Logger, solver acmez.Solver, a Authority, accountPEM []byte) *certmagic.Config {
	cfg := certmagic.New(m.cache, certmagic.Config{
		Storage:            storage,
		KeySource:          keySource{key: p.keys.cert},
		Logger:             zl,
		OCSP:               certmagic.OCSPConfig{DisableStapling: true},
		Issuers:            []certmagic.Issuer{},
		RenewalWindowRatio: times.renewWhenLeft,
	})
	// certmagic.New fills every zero field from its package-level Default;
	// put back the ones that would change behaviour, so that nothing set
	// there by other code reaches this machine.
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

	// TestCA is the CA itself: certmagic sends retries to TestCA, and a
	// retry must go to the same authority, under the same account.
	// ListenHost is the challenge listener's descriptor (D-5); the port is
	// any, and never bound. HTTPProxy sends every request through the
	// gateway's relay (D-12); set, it keeps the library's default,
	// http.ProxyFromEnvironment, from ever being used.
	iss := certmagic.NewACMEIssuer(cfg, certmagic.ACMEIssuer{
		CA:                        a.DirectoryURL,
		TestCA:                    a.DirectoryURL,
		Agreed:                    true,
		Profile:                   a.Profile,
		TrustedRoots:              a.Roots,
		DisableHTTPChallenge:      true,
		DisableDistributedSolvers: true,
		ListenHost:                m.listenHost,
		AltTLSALPNPort:            443,
		HTTPProxy:                 p.relayProxy,
		Logger:                    zl,
	})
	// As for the config: NewACMEIssuer copies zero fields from DefaultACME.
	iss.Email = ""
	iss.AccountKeyPEM = ""
	iss.ExternalAccount = nil
	// The account Setup (or SetupWildcard) opened: certmagic looks it up
	// by its key and registers no account of its own making
	// (ACMEIssuer.GetAccount, only ever reached with a key). Without a key
	// the library would register one on first use, under an email it finds
	// in a package-level variable shared by the whole process, so newMagic
	// refuses to build the issuers when there is no key.
	iss.AccountKeyPEM = string(accountPEM)
	// A DNS solver of the issuer's own makes DNS its only challenge
	// (certmagic's newACMEClient); without one, TLS-ALPN is. A nil solver
	// is set explicitly: NewACMEIssuer copies DefaultACME's.
	iss.DNS01Solver = nil
	if solver != nil {
		iss.DNS01Solver = solver
	}
	iss.DisableTLSALPNChallenge = solver != nil
	iss.NewAccountFunc = nil
	iss.NotBefore, iss.NotAfter = 0, 0
	cfg.Issuers = []certmagic.Issuer{iss}
	return cfg
}

// configForCert is the cache's GetConfigForCert: the configuration that
// renews a certificate in the cache, chosen by the certificate's names
// (certRoute). One with no names, or with both kinds, has none, and the
// library leaves it alone. A wildcard's is the one the issuer its grant
// names for it chooses (wildConfig): the machine's wildcard by the grant's
// wildcard issuer, a wildcard portal by its own ("Proposed for phase P",
// P-C9), whichever account the certificate in the cache was issued under: a
// certificate is never renewed under an account the grant no longer names.
// (If that configuration's authority holds nothing for the name, the
// library obtains a new certificate from it instead.) A wildcard
// certificate of more than one name is none blue asks for. With no account
// to choose, the library leaves it alone.
func (m *magic) configForCert(c certmagic.Certificate) (*certmagic.Config, error) {
	wild, ok := certRoute(c.Names)
	switch {
	case !ok:
		return nil, errNoConfig
	case wild:
		if len(c.Names) != 1 {
			return nil, errNoConfig
		}
		s, ok := subjectFromIdentifier(c.Names[0])
		if !ok {
			return nil, errNoConfig
		}
		if cfg := m.wildConfig(s); cfg != nil {
			return cfg, nil
		}
		return nil, errNoConfig
	}
	return m.cfg, nil
}

// configFor is the configuration that obtains and renews the certificate of
// s, or nil if there is none: a wildcard whose grant names an account blue
// does not hold.
func (m *magic) configFor(s certSubject) *certmagic.Config {
	if s.wildcard {
		return m.wildConfig(s)
	}
	return m.cfg
}

// wildConfig is the configuration of the wildcard certificate s that the
// issuer its grant names chose when set last took it (chooseWildcardIssuer):
// dnsCfg for the first account, wildCfg for the second, or nil for none. A
// wildcard set did not keep is chosen for by the grant last accepted.
func (m *magic) wildConfig(s certSubject) *certmagic.Config {
	m.amu.Lock()
	c, ok := m.choices[s]
	m.amu.Unlock()
	if !ok {
		c = chooseWildcardIssuer(m.issuer(s), m.first, m.second)
	}
	return m.configOf(c)
}

// configOf is the configuration of a choice.
func (m *magic) configOf(c issuerChoice) *certmagic.Config {
	switch c {
	case issuerFirst:
		return m.dnsCfg
	case issuerSecond:
		return m.wildCfg
	}
	return nil
}

// otherWildConfigs are the wildcard configurations other than cfg.
func (m *magic) otherWildConfigs(cfg *certmagic.Config) []*certmagic.Config {
	var out []*certmagic.Config
	for _, c := range []*certmagic.Config{m.dnsCfg, m.wildCfg} {
		if c != nil && c != cfg {
			out = append(out, c)
		}
	}
	return out
}

// issuerKey is the key under which certmagic stores what cfg's one issuer
// obtained: its authority's host and path.
func issuerKey(cfg *certmagic.Config) string {
	return cfg.Issuers[0].IssuerKey()
}

func (m *magic) certificate(hello *tls.ClientHelloInfo, n names.Name, s certSubject) (*tls.Certificate, error) {
	if isChallengeHello(hello) {
		// The authority validates a name's own certificate by TLS-ALPN, and
		// a wildcard's by DNS only: a name under a wildcard has no
		// challenge to answer.
		if s.wildcard || s.name != n {
			return nil, errNotChallenge
		}
		// certmagic looks challenges up by the hello's server name; give it
		// the checked name instead of what the client sent.
		h := *hello
		h.ServerName = n.String()
		c, err := m.cfg.GetCertificate(&h)
		if err != nil || c == nil {
			return nil, errNotChallenge
		}
		return c, nil
	}
	// The certificate is blue's choice, not the library's: while a renewal
	// is being taken up the cache holds the old certificate and the new.
	c, ok := m.served(s)
	if !ok {
		return nil, errNoCertificate
	}
	return c, nil
}

// served returns the certificate blue serves for s: of those in the cache
// that name exactly s's identifier, the one valid now, by blue's time, that
// expires last.
func (m *magic) served(s certSubject) (*tls.Certificate, bool) {
	id := s.identifier()
	var leaves []*x509.Certificate
	var certs []tls.Certificate
	for _, c := range m.cache.AllMatchingCertificates(id) {
		if !slices.Contains(c.Names, id) {
			continue
		}
		leaves = append(leaves, c.Leaf)
		certs = append(certs, c.Certificate)
	}
	i := latestValid(leaves, m.now())
	if i < 0 {
		return nil, false
	}
	c := certs[i]
	return &c, true
}

// latestValid is the rule of which certificate is served (SPEC §5): of
// leaves, the one valid at now that expires last, as its index; -1 if none
// is valid at now. An expired certificate is never chosen, and there is no
// fallback.
func latestValid(leaves []*x509.Certificate, now time.Time) int {
	best := -1
	for i, l := range leaves {
		if l == nil || now.Before(l.NotBefore) || !now.Before(l.NotAfter) {
			continue
		}
		if best < 0 || l.NotAfter.After(leaves[best].NotAfter) {
			best = i
		}
	}
	return best
}

func (m *magic) has(n certSubject) bool {
	_, ok := m.served(n)
	return ok
}

func (m *magic) expiry(n certSubject) (time.Time, bool) {
	c, ok := m.served(n)
	if !ok {
		return time.Time{}, false
	}
	return c.Leaf.NotAfter, true
}

// look is what the restart rules need of n (certJobs.look): whether a valid
// certificate is in hand and how long, by blue's time, it has left, and
// whether the last attempt failed.
func (m *magic) look(n certSubject) (valid bool, left time.Duration, failing bool) {
	failing = m.attempts(n).failures > 0
	if c, ok := m.served(n); ok {
		return true, c.Leaf.NotAfter.Sub(m.now()), failing
	}
	return false, 0, failing
}

// certmagic's events that say an attempt for a certificate began, succeeded
// or failed. Each carries the certificate's subject as "identifier": a name,
// or "*.<label>.<zone>" for a wildcard; the renewal events are the same
// three, with "renewal" set.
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
//
// ctx is the context of the call that made the attempt: one of blue's jobs
// (jobOf), or the library's maintenance. An event of a job blue has
// cancelled is not counted: a restart is not a failure, and the attempt it
// cut short fails only because it was cut short. Nor is an event for a
// certificate no longer kept.
func (m *magic) onEvent(ctx context.Context, event string, data map[string]any) error {
	if !attemptEvent(event) || ctx.Err() != nil {
		return nil
	}
	id, _ := data["identifier"].(string)
	n, ok := subjectFromIdentifier(id)
	if !ok || !m.jobs.kept(n) {
		return nil
	}
	if event != eventObtaining {
		// The job's first attempt, if this was it, has ended. amu is not
		// held here: the jobs look at the attempts.
		m.jobs.attemptEnded(ctx)
	}
	_, ours := jobOf(ctx)
	if renewal, _ := data["renewal"].(bool); event == eventObtained && renewal && !ours {
		// The library's maintenance renewed n. Its event comes before the
		// new certificate is in the cache, so blue takes it up itself. (A
		// job of blue's own takes up what it obtained: manage.)
		m.cacheRenewed(n)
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

func (m *magic) attempts(n certSubject) certAttempts {
	m.amu.Lock()
	defer m.amu.Unlock()
	return m.tried[n]
}

// cacheRenewed loads n's renewed certificate from storage into the cache, in
// a goroutine of its own, and then tells the machine, so that a report holds
// its expiry. The library's maintenance, once its renewal call returns,
// replaces the old certificate with the new one in the cache too; served
// chooses the new one in the meantime.
func (m *magic) cacheRenewed(n certSubject) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx.Err() != nil {
		return
	}
	cfg := m.configFor(n)
	if cfg == nil {
		return
	}
	m.wg.Go(func() {
		if _, err := cfg.CacheManagedCertificate(m.ctx, n.identifier()); err != nil {
			if m.ctx.Err() == nil {
				m.log.Warn("certificate renewed but not loaded", "name", n.String())
			}
			return
		}
		m.log.Info("certificate renewed", "name", n.String())
		m.changed()
	})
}

// set makes want the names kept. A new name waits its turn (certJobs); one
// kept that is failing with no valid certificate starts its attempts again,
// since a new grant has arrived (restartOnChange).
//
// It also takes, for each wildcard certificate kept, the issuer that the
// grant last accepted names for it (issuerNamed, chooseWildcardIssuer): the
// grant's wildcard issuer for the machine's wildcard, a wildcard portal's
// own for that portal's ("Proposed for phase P", P-C9). If that changes the
// account a wildcard's certificate is issued under (the first account
// before any was chosen), its attempts are forgotten and its job starts
// again at once, under the newly named account; the certificate in hand is
// still served until the new one is (manage).
func (m *magic) set(want []certSubject) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx.Err() != nil {
		return
	}
	next := make(map[certSubject]issuerChoice)
	var moved []certSubject
	m.amu.Lock()
	for _, n := range want {
		if !n.wildcard {
			continue
		}
		choice := chooseWildcardIssuer(m.issuer(n), m.first, m.second)
		was, ok := m.choices[n]
		if !ok {
			was = issuerFirst
		}
		if choice != was {
			moved = append(moved, n)
		}
		next[n] = choice
	}
	m.choices = next
	m.amu.Unlock()
	for _, n := range moved {
		m.amu.Lock()
		delete(m.tried, n)
		m.amu.Unlock()
		m.jobs.restart(n, "the grant names another certificate account", func(*nameJob) bool { return true })
	}
	for _, n := range m.jobs.set(want) {
		m.amu.Lock()
		delete(m.tried, n)
		m.amu.Unlock()
		// Stop the cache's maintenance from renewing it.
		m.cache.RemoveManaged([]certmagic.SubjectIssuer{{Subject: n.identifier()}})
		m.log.Info("certificate no longer kept", "name", n.String())
	}
	m.jobs.restartChanged("new grant")
}

// manage is one job of n (certJobs): it loads n's certificate from storage,
// renewing it first if it is due, or obtains one. It uses only certmagic's
// non-interactive calls, which never read standard input, and retries with
// certmagic's own delays until ctx ends. Once the certificate is cached, the
// cache's maintenance renews it.
//
// For the wildcard's certificate, the configuration is the one the grant's
// issuer chose (configFor). With none, no order is placed (noAccount). A
// certificate held under the other account is served until the chosen
// account's is in hand (holdOther), and then no longer (dropOthers).
func (m *magic) manage(ctx context.Context, n certSubject) {
	name := n.identifier()
	cfg := m.configFor(n)
	if cfg == nil {
		m.holdOther(ctx, n, nil)
		m.noAccount(n)
		return
	}
	cert, err := cfg.CacheManagedCertificate(ctx, name)
	if err == nil {
		if !cert.NeedsRenewal(cfg) {
			m.dropOthers(n, cfg)
			m.log.Info("certificate loaded", "name", name)
			m.changed()
			return
		}
		if err := cfg.RenewCertAsync(ctx, name, false); err != nil {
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
		m.holdOther(ctx, n, cfg)
		if err := cfg.ObtainCertAsync(ctx, name); err != nil {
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
	if _, err := cfg.CacheManagedCertificate(ctx, name); err != nil {
		m.log.Warn("certificate obtained but not loaded", "name", name)
		return
	}
	m.dropOthers(n, cfg)
	m.log.Info("certificate obtained", "name", name)
	// certmagic's event for the success comes before the certificate is in
	// the cache; a report made now holds its expiry.
	m.changed()
}

// noAccount records that no order is placed for n, the wildcard's
// certificate, because the grant names an account blue does not hold. It
// counts as many failures as raise the certificate alarm: no attempt will
// be made until a new grant arrives, so waiting for failures to add up
// would never raise it. No attempt began, so the time of the last attempt
// is left as it was.
func (m *magic) noAccount(n certSubject) {
	m.amu.Lock()
	a := m.tried[n]
	a.failures = max(a.failures, certificateFailures)
	a.lastError = certErrNoAccount
	m.tried[n] = a
	m.amu.Unlock()
	m.log.Warn("certificate not asked for: the grant names a certificate account blue does not hold", "name", n.String())
	m.changed()
}

// holdOther puts in the cache, for the wildcard n with no valid certificate
// in hand, the certificate stored under the other account (any account but
// cfg's), so that it is served until the account the grant now names has
// one. The cache's maintenance never renews it under that account
// (configForCert).
func (m *magic) holdOther(ctx context.Context, n certSubject, cfg *certmagic.Config) {
	if !n.wildcard || m.has(n) {
		return
	}
	for _, o := range m.otherWildConfigs(cfg) {
		if _, err := o.CacheManagedCertificate(ctx, n.identifier()); err == nil {
			m.log.Info("certificate of the other account served until a new one is obtained", "name", n.String())
			m.changed()
		}
	}
}

// dropOthers takes out of the cache the certificates of the wildcard n
// issued under any account but cfg's, once cfg's is in hand.
func (m *magic) dropOthers(n certSubject, cfg *certmagic.Config) {
	if !n.wildcard {
		return
	}
	for _, o := range m.otherWildConfigs(cfg) {
		m.cache.RemoveManaged([]certmagic.SubjectIssuer{{Subject: n.identifier(), IssuerKey: issuerKey(o)}})
	}
}

// tunnelUp starts again the attempts of each name failing with no valid
// certificate (restartOnChange): the authority's challenge can reach blue
// again.
func (m *magic) tunnelUp() { m.jobs.restartChanged("tunnel up") }

// tick starts again the renewal of each certificate with less than two days
// left that is still failing (restartUrgent). The machine's check loop calls
// it, every Config.AlarmEvery (a minute) and on each nudge, which is fine
// enough for a rule counted in hours.
func (m *magic) tick() { m.jobs.restartUrgent() }

func (m *magic) stop() {
	m.mu.Lock()
	m.cancel()
	m.mu.Unlock()
	m.jobs.stop()
	m.wg.Wait()
	m.cache.Stop()
	// Last, when nothing of certmagic's is left to accept on it.
	m.chal.close()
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
