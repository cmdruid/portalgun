package red

import (
	"errors"
	"log/slog"
	"slices"
	"strings"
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
	// defaultReportGap is ReportGap's default (SPEC §11, "Red's limits"):
	// blue reports at most once every ten seconds (ReportSoon's default),
	// so an honest machine loses nothing to it.
	defaultReportGap = time.Second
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
	// pace counts the tunnels of each machine key in the file (P-C16), and
	// paceLog gates the line logged for one refused for its pace.
	pace    *tunnelPace
	paceLog logGate
	// strangerLog gates the line logged for a tunnel whose key is in no
	// grant.
	strangerLog logGate
	// relays counts the CONNECT relays on port 80 (relay.go).
	relays relayBook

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
	// routes maps each name a static or fixed entry holds to the machine key
	// of the first grant in the file that covers it. Grant.Lookup on that
	// grant has the last word.
	routes map[names.Name]signed.PublicKey
	// parents maps each wildcard portal's name, "<label>.<zone>", to the
	// machine key of the first grant in the file that holds it ("Proposed
	// for phase P", P-C5): a name exactly one label under it, with no route
	// of its own, leads there.
	parents map[names.Name]signed.PublicKey
	// challenges maps each challenge name, fully qualified and in lower
	// case, to the keys of the grants that hold its label as their wildcard
	// or as a wildcard portal, so that a DNS question reads what is held for
	// its one name and nothing else.
	challenges map[string][]signed.PublicKey
}

// portalGrant is one accepted grant.
type portalGrant struct {
	grant    *grant.Grant
	envelope []byte
	// challenges are the challenge names of the grant (challengeNames).
	challenges []string
}

// newFile builds the file in force from p's grants, under zone. It is a pure
// function of p and zone.
func newFile(p *grant.Pushed, zone string) *file {
	nf := &file{
		statement:  p.StatementEnvelope,
		grants:     make(map[signed.PublicKey]*portalGrant, len(p.Grants)),
		routes:     make(map[names.Name]signed.PublicKey),
		parents:    make(map[names.Name]signed.PublicKey),
		challenges: make(map[string][]signed.PublicKey),
	}
	for _, pg := range p.Grants {
		key, err := signed.ParsePublicKey(signed.Ed25519, pg.Grant.PortalKey)
		if err != nil {
			continue // OpenPushed has checked the key; this cannot happen
		}
		if nf.grants[key] != nil {
			continue // OpenPushed leaves out a second grant of one key
		}
		cn := challengeNames(pg.Grant, zone)
		for _, name := range cn {
			nf.challenges[name] = append(nf.challenges[name], key)
		}
		nf.grants[key] = &portalGrant{grant: pg.Grant, envelope: pg.Envelope, challenges: cn}
		for _, e := range pg.Grant.Entries {
			n, err := names.Parse(e.Name)
			if err != nil {
				continue
			}
			m := nf.routes
			if e.Kind == grant.KindWildcard {
				m = nf.parents
			}
			if _, taken := m[n]; !taken {
				m[n] = key
			}
		}
	}
	return nf
}

// challengeNames returns the challenge names of g under zone, fully
// qualified and in lower case: the machine wildcard's, then each wildcard
// portal's, in the grant's order ("Proposed for phase P", P-C8). Each is
// "_acme-challenge.<label>.<zone>." for a label the grant holds a wildcard
// certificate under, and no other.
func challengeNames(g *grant.Grant, zone string) []string {
	var out []string
	if g.Wildcard != "" {
		out = append(out, dnsanswer.Name(g.Wildcard, zone))
	}
	for _, e := range g.Entries {
		if e.Kind != grant.KindWildcard {
			continue
		}
		label, rest, ok := strings.Cut(e.Name, ".")
		if !ok || rest != zone {
			continue // the grant's own check has refused it; this cannot happen
		}
		name := dnsanswer.Name(label, zone)
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// lookup returns the machine key and the grant that cover n, and the name
// n counts as in red's per-name limits ("Proposed for phase P", P-C7): n
// itself for a name an entry holds exactly, and the wildcard portal's name
// for a name it covers, so that every name under one label counts as one.
//
// A name a static or fixed entry holds goes to that entry's machine, even
// when it is also one label under another machine's wildcard portal (P-C5);
// only a name with no route of its own is looked up by its parent. The
// grant's own Lookup has the last word, so red and blue agree on what an
// entry covers: a wildcard portal's own name and a name two labels under it
// are covered by nothing.
func (f *file) lookup(n names.Name) (signed.PublicKey, *portalGrant, names.Name, bool) {
	key, ok := f.routes[n]
	limitName := n
	if !ok {
		p, under := grant.Parent(n)
		if !under {
			return signed.PublicKey{}, nil, names.Name{}, false
		}
		if key, ok = f.parents[p]; !ok {
			return signed.PublicKey{}, nil, names.Name{}, false
		}
		limitName = p
	}
	pg := f.grants[key]
	if pg == nil {
		return signed.PublicKey{}, nil, names.Name{}, false
	}
	if _, ok := pg.grant.Lookup(n); !ok {
		return signed.PublicKey{}, nil, names.Name{}, false
	}
	return key, pg, limitName, true
}

func newState(cfg Config) (*state, error) {
	if cfg.TunnelName.IsZero() {
		return nil, errors.New("red: config has no tunnel name")
	}
	if cfg.AdminKey.Algorithm() != signed.ECDSAP256 {
		return nil, errors.New("red: config's admin key is not an ECDSA P-256 key")
	}
	if cfg.HelloTimeout < 0 || cfg.OpenTimeout < 0 || cfg.SendTimeout < 0 || cfg.ReportGap < 0 {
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
	if cfg.ReportGap == 0 {
		cfg.ReportGap = defaultReportGap
	}
	lim, err := limitsOf(cfg)
	if err != nil {
		return nil, err
	}
	dnsLim, err := dnsLimitsOf(cfg)
	if err != nil {
		return nil, err
	}
	burst, every, ok := paceOf(cfg)
	if !ok {
		return nil, errors.New("red: config has a negative pace of tunnels")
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
		pace:       newTunnelPace(burst, every),
		relays:     newRelayBook(),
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
	nf := newFile(p, s.zone())

	var (
		tunnels []*portal
		kicks   []*portal
		victims []*browserConn
	)
	s.mu.Lock()
	old := s.file
	s.file = nf
	for key, pt := range s.portals {
		// A challenge value carries no label: it is kept only while the
		// machine's grant still holds every label it might have been taken
		// for. A machine whose grant drops one of its challenge names, or
		// holds none, loses what it had (P-C8).
		if !keepsValues(old.grantOf(key), nf.grants[key]) {
			pt.values = nil
		}
	}
	for key := range s.notes {
		if nf.grants[key] == nil {
			delete(s.notes, key) // a machine that leaves the file takes its notes with it
		}
	}
	// A machine that leaves the file takes its pace with it.
	s.pace.keep(func(key signed.PublicKey) bool { return nf.grants[key] != nil }, s.cfg.Clock.Elapsed())
	// And its relays and their pace; a relay to a host its grant no longer
	// lists is cut as well.
	s.relays.keep(func(key signed.PublicKey) bool { return nf.grants[key] != nil }, s.cfg.Clock.Elapsed())
	relayCuts := s.relayCuts(nf)
	for key, pt := range s.portals {
		pg := nf.grants[key]
		if pg == nil {
			tunnels = append(tunnels, pt)
			continue
		}
		// The machine's sender compares with what it last sent, so a
		// machine whose grant and statement are unchanged is sent nothing.
		kicks = append(kicks, pt)
		// A connection stays only while the file still routes its name to
		// its machine: by the machine's own grant, and not to an exact
		// holder elsewhere.
		for c := range pt.conns {
			if k, _, _, ok := nf.lookup(c.name); !ok || k != key {
				victims = append(victims, c)
			}
		}
	}
	s.mu.Unlock()

	for _, pt := range tunnels {
		s.log.Info("machine removed from the file; closing its tunnel", "portal", pt.name)
		_ = pt.tun.Close()
	}
	if len(relayCuts) > 0 {
		s.log.Info("relays no longer granted; cutting them", "relays", len(relayCuts))
	}
	for _, cut := range relayCuts {
		cut()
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

// keepsValues reports whether a machine whose grant goes from old to nw
// keeps the challenge values it holds: nw holds a challenge name, and every
// challenge name old held. Either may be nil.
func keepsValues(old, nw *portalGrant) bool {
	if old == nil || nw == nil || len(nw.challenges) == 0 {
		return false
	}
	for _, name := range old.challenges {
		if !slices.Contains(nw.challenges, name) {
			return false
		}
	}
	return true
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

// connected is Connected.
func (s *state) connected(key signed.PublicKey) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.portals[key]
	return ok
}
