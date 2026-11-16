package red

import (
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/dnsanswer"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// The defaults of red's own time limits: HelloTimeout's (SPEC §11), and
// OpenTimeout's and SendTimeout's, which take the same value.
const (
	defaultHelloTimeout = 10 * time.Second
	defaultOpenTimeout  = 10 * time.Second
	defaultSendTimeout  = 10 * time.Second
)

// state is a red: its configuration, the file in force, and the
// tunnels and browser connections it holds.
//
// Locking: mu guards file and machines, and each machine's conns, byName and
// its other fields marked so. It is held only to look up or change these,
// never while sending, copying bytes or closing a connection. loadMu
// serialises Load, so that two files are never compared against each other
// out of order.
type state struct {
	cfg Config
	log *slog.Logger
	id  *tunnel.Identity
	// lim counts connections against the limits. Its lock is taken under
	// mu, never the other way round.
	lim *limiter

	loadMu sync.Mutex

	mu      sync.Mutex
	file    *file                        // nil until the first Load
	portals map[signed.PublicKey]*portal // the live tunnel of each machine
	notes   map[signed.PublicKey]*note   // what red notes of each machine in the file
	serving int                          // calls of Serve now running

	// dnsMu guards dns, and is taken before mu. dns is the listener while it
	// runs.
	dnsMu     sync.Mutex
	dns       *dnsListener
	dnsCounts dnsCounts
	// noDNSLogged says the file was logged as one whose wildcards cannot get
	// certificates, for want of an address; guarded by dnsMu.
	noDNSLogged bool
	// dnsRetryStop and dnsRetryDone belong to the goroutine that tries
	// again to open the DNS listener after it could not be opened, while it
	// runs; guarded by dnsMu. Closing dnsRetryStop ends it, and dnsRetryDone
	// is closed when it has ended.
	dnsRetryStop, dnsRetryDone chan struct{}
	// dnsLim is the DNS listener's limits. dnsUDPRate and dnsTCPRate count
	// each source's questions over UDP and over TCP apart, and dnsBudget the
	// full UDP answers of all sources; they outlive the listener.
	dnsLim     dnsLimits
	dnsUDPRate *rateTable
	dnsTCPRate *rateTable
	dnsBudget  *answerBudget
}

// file is a pushed file in force.
type file struct {
	statement []byte                            // the statement's envelope
	grants    map[signed.PublicKey]*portalGrant // by machine key
	// routes maps each name to the machine key of the first grant in the
	// file that covers it. Grant.Lookup on that grant has the last word.
	routes map[names.Name]signed.PublicKey
	// challenges maps each wildcard's challenge name, fully qualified and in
	// lower case, to the keys of the grants that hold the wildcard, so that a
	// DNS question reads what is held for its one name and nothing else.
	challenges map[string][]signed.PublicKey
}

// portalGrant is one accepted grant.
type portalGrant struct {
	grant    *grant.Grant
	envelope []byte
}

// lookup returns the grant that covers n, and its key.
func (f *file) lookup(n names.Name) (signed.PublicKey, *portalGrant, bool) {
	key, ok := f.routes[n]
	if !ok {
		return signed.PublicKey{}, nil, false
	}
	pg := f.grants[key]
	if pg == nil {
		return signed.PublicKey{}, nil, false
	}
	if _, ok := pg.grant.Lookup(n); !ok {
		return signed.PublicKey{}, nil, false
	}
	return key, pg, true
}

// takesKey reports whether n is a static or fixed name, in a grant in force,
// whose entry's mode has a key (K-80). It reads the file under mu, as the
// port-443 path does, through file.lookup. A random name never takes keys.
func (s *state) takesKey(n names.Name) bool {
	s.mu.Lock()
	f := s.file
	s.mu.Unlock()
	return f.takesKey(n)
}

// takesKey is state.takesKey on a file; a nil file holds no name.
func (f *file) takesKey(n names.Name) bool {
	if f == nil {
		return false
	}
	_, pg, ok := f.lookup(n)
	if !ok {
		return false
	}
	e, ok := pg.grant.Lookup(n)
	return ok && e.Kind != grant.KindRandom && e.Mode.HasKey()
}

func newState(cfg Config) (*state, error) {
	if cfg.TunnelName.IsZero() {
		return nil, errors.New("red: config has no tunnel name")
	}
	if cfg.AdminKey.Algorithm() != signed.ECDSAP256 {
		return nil, errors.New("red: config's admin key is not an ECDSA P-256 key")
	}
	if cfg.HelloTimeout < 0 || cfg.OpenTimeout < 0 || cfg.SendTimeout < 0 {
		return nil, errors.New("red: config has a negative time limit")
	}
	if cfg.HelloTimeout == 0 {
		cfg.HelloTimeout = defaultHelloTimeout
	}
	if cfg.OpenTimeout == 0 {
		cfg.OpenTimeout = defaultOpenTimeout
	}
	if cfg.SendTimeout == 0 {
		cfg.SendTimeout = defaultSendTimeout
	}
	lim, err := limitsOf(cfg)
	if err != nil {
		return nil, err
	}
	dnsLim, err := dnsLimitsOf(cfg)
	if err != nil {
		return nil, err
	}
	id, err := tunnel.NewIdentity(cfg.Key)
	if err != nil {
		return nil, errors.New("red: config's key is not an Ed25519 private key")
	}
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if cfg.Clock == nil {
		cfg.Clock = clock.System()
	}
	return &state{
		cfg: cfg, log: log, id: id, lim: newLimiter(lim),
		dnsLim:     dnsLim,
		dnsUDPRate: newHeldRateTable(dnsLim.rate, dnsLim.rateSources),
		dnsTCPRate: newRateTable(dnsLim.rate, dnsLim.rateSources),
		dnsBudget:  newAnswerBudget(dnsLim.answerBudget),
		portals:    make(map[signed.PublicKey]*portal),
		notes:      make(map[signed.PublicKey]*note),
	}, nil
}

// load is Load.
func (s *state) load(pushed []byte) (*grant.Pushed, error) {
	s.loadMu.Lock()
	defer s.loadMu.Unlock()

	p, err := grant.OpenPushed(pushed, s.cfg.AdminKey, s.id.Public())
	if err != nil {
		s.log.Warn("pushed file refused; the file in force is kept", "reason", pushedReason(err))
		return nil, err
	}
	s.install(p)
	return p, nil
}

// loadJudged is LoadJudged.
func (s *state) loadJudged(p *grant.Pushed) error {
	if p == nil || p.Statement == nil || p.Statement.TunnelKey != s.id.Public().String() {
		return ErrNotJudged
	}
	s.loadMu.Lock()
	defer s.loadMu.Unlock()
	s.install(p)
	return nil
}

// install puts exactly p's grants in force in one step. The caller holds
// loadMu.
func (s *state) install(p *grant.Pushed) {
	nf := &file{
		statement:  p.StatementEnvelope,
		grants:     make(map[signed.PublicKey]*portalGrant, len(p.Grants)),
		routes:     make(map[names.Name]signed.PublicKey),
		challenges: make(map[string][]signed.PublicKey),
	}
	for _, pg := range p.Grants {
		key, err := signed.ParsePublicKey(signed.Ed25519, pg.Grant.PortalKey)
		if err != nil {
			continue // OpenPushed has checked the key; this cannot happen
		}
		if pg.Grant.Wildcard != "" {
			name := dnsanswer.Name(pg.Grant.Wildcard, s.zone())
			nf.challenges[name] = append(nf.challenges[name], key)
		}
		nf.grants[key] = &portalGrant{grant: pg.Grant, envelope: pg.Envelope}
		for _, e := range pg.Grant.Entries {
			list := e.Names
			if e.Kind != grant.KindRandom {
				list = []string{e.Name}
			}
			for _, text := range list {
				n, err := names.Parse(text)
				if err != nil {
					continue
				}
				if _, taken := nf.routes[n]; !taken {
					nf.routes[n] = key
				}
			}
		}
	}

	var (
		tunnels []*portal
		kicks   []*portal
		victims []*browserConn
	)
	s.mu.Lock()
	old := s.file
	s.file = nf
	for key, pt := range s.portals {
		// A challenge value is kept only for the wildcard it was taken
		// for: a machine whose grant no longer holds it, or holds another,
		// loses what it had.
		if pg := nf.grants[key]; pg == nil || pg.grant.Wildcard == "" || old.grantOf(key) == nil || old.grantOf(key).grant.Wildcard != pg.grant.Wildcard {
			pt.values = nil
		}
	}
	for key := range s.notes {
		if nf.grants[key] == nil {
			delete(s.notes, key) // a machine that leaves the file takes its notes with it
		}
	}
	for key, pt := range s.portals {
		pg := nf.grants[key]
		if pg == nil {
			tunnels = append(tunnels, pt)
			continue
		}
		// The machine's sender compares with what it last sent, so a
		// machine whose grant and statement are unchanged is sent nothing.
		kicks = append(kicks, pt)
		for c := range pt.conns {
			if _, ok := pg.grant.Lookup(c.name); !ok {
				victims = append(victims, c)
			}
		}
	}
	s.mu.Unlock()

	for _, pt := range tunnels {
		s.log.Info("machine removed from the file; closing its tunnel", "portal", pt.name)
		_ = pt.tun.Close()
	}
	for _, c := range victims {
		s.log.Info("name no longer granted; closing its connection", "name", c.name.String())
		c.close()
	}
	for _, pt := range kicks {
		pt.kick()
	}
	s.syncDNS()
	for _, rj := range p.Rejected {
		s.log.Warn("grant left out of the pushed file", "index", rj.Index, "reason", grantReason(rj.Err))
	}
	s.log.Info("pushed file loaded", "grants", len(p.Grants), "rejected", len(p.Rejected))
}

// pushedReason is a fixed text for why a pushed file was refused. The errors
// of the grant and signed packages hold no input, but red logs only its own
// texts all the same.
func pushedReason(err error) string {
	switch {
	case errors.Is(err, grant.ErrStatement):
		return "statement refused"
	case errors.Is(err, grant.ErrSize):
		return "file too large"
	case errors.Is(err, grant.ErrFormat):
		return "format not supported"
	case errors.Is(err, grant.ErrSpelling):
		return "not in the accepted spelling"
	}
	return "refused"
}

// grantReason is a fixed text for why one grant was left out.
func grantReason(err error) string {
	switch {
	case errors.Is(err, signed.ErrSignature):
		return "signature does not verify"
	case errors.Is(err, signed.ErrForm), errors.Is(err, signed.ErrSize):
		return "envelope refused"
	case errors.Is(err, grant.ErrOtherPush):
		return "not signed with the statement"
	case errors.Is(err, grant.ErrInvalid):
		return "grant invalid"
	case errors.Is(err, grant.ErrFormat):
		return "format not supported"
	case errors.Is(err, grant.ErrSpelling), errors.Is(err, grant.ErrSize):
		return "grant not in the accepted spelling"
	}
	return "refused"
}

// statementAndGrant returns what machine key should hold now: the statement
// in force and its grant's envelope, or false if it has no grant.
func (s *state) statementAndGrant(key signed.PublicKey) ([]byte, []byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil, nil, false
	}
	pg := s.file.grants[key]
	if pg == nil {
		return nil, nil, false
	}
	return s.file.statement, pg.envelope, true
}

// known reports whether key is the machine key of a grant in force.
func (s *state) known(key signed.PublicKey) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.file != nil && s.file.grants[key] != nil
}

// connected is Connected.
func (s *state) connected(key signed.PublicKey) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.portals[key]
	return ok
}
