package blue

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/sockpath"
)

// A Unix socket as a destination (SPEC §6, "Proposed for phase N"): the
// admin names a socket by its absolute path. Every connection to it is made
// only after its path is walked and judged (sockpath.Open), and to the file
// the walk opened, through /proc/self/fd (sockpath.Opened.Connect), never
// by its path. Every SocketsEvery, and at each grant accepted, every socket
// path of the grant in force is walked without connecting, for the word the
// report carries (socketsPass). Nothing raises an alarm: a refusal is
// answered 502 and logged with its word, at most once every busyLogEvery
// for a name.

// defaultSocketsEvery is SocketsEvery's default.
const defaultSocketsEvery = time.Minute

// socketsEvery is Config.SocketsEvery, with its default.
func (c Config) socketsEvery() time.Duration {
	return orDefault(c.SocketsEvery, defaultSocketsEvery)
}

// socketWords is what blue last found of the way to one socket: the word
// of the last walk of its path, and of the last connection to it since blue
// started ("" if there was none). Words are grant's fixed words.
type socketWords struct {
	path, connect string
}

// socketState is what blue knows of the sockets the grant in force leads
// to, by path, and the per-name gate of its log lines of refusals.
type socketState struct {
	mu sync.Mutex
	// words holds each socket path of the grant in force; a path the
	// grant no longer has is forgotten at the next pass.
	words map[string]socketWords
	// said is the path word the log last gave for each name.
	said map[string]string
	// ports holds the word of the last connection to each port since blue
	// started (N-27); a port the grant in force no longer has is forgotten
	// at the next pass.
	ports map[int]string
	// refusals gates the log line of each refused connection, by name.
	refusals nameLogGate
}

// socketWordsOf is what blue last found of the socket at path.
func (p *portal) socketWordsOf(path string) socketWords {
	s := &p.sockets
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.words[path]
}

// portWordOf is the word of the last connection to the port, "" if there
// was none since blue started.
func (p *portal) portWordOf(port int) string {
	s := &p.sockets
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ports[port]
}

// recordPort records word as the last connection's to the port. A change
// is reported soon.
func (p *portal) recordPort(port int, word string) {
	s := &p.sockets
	s.mu.Lock()
	if s.ports == nil {
		s.ports = map[int]string{}
	}
	was := s.ports[port]
	s.ports[port] = word
	s.mu.Unlock()
	if word != was {
		p.nudgeReport()
	}
}

// recordConnect records word as the last connection's to the socket at
// path, and, if word is a walk's, as its path's too: the walk at the
// connection saw it so. A change is reported soon.
func (p *portal) recordConnect(path, word string) {
	s := &p.sockets
	s.mu.Lock()
	if s.words == nil {
		s.words = map[string]socketWords{}
	}
	was := s.words[path]
	w := was
	w.connect = word
	if grant.PathWord(word) {
		w.path = word
	}
	s.words[path] = w
	s.mu.Unlock()
	if w != was {
		p.nudgeReport()
	}
}

// socketsLoop runs socketsPass every SocketsEvery until ctx ends. Run runs
// one pass before it serves, and starts this loop after.
func (p *portal) socketsLoop(ctx context.Context) {
	t := time.NewTicker(p.cfg.socketsEvery())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		p.socketsPass()
	}
}

// socketsPass walks the path of every socket the grant in force leads to,
// without connecting (sockpath.Open, then Close), and records its word;
// paths the grant no longer has are forgotten. A name whose path word
// changed is logged with the new word: its name and the word, never the
// path.
func (p *portal) socketsPass() {
	g := p.inForce()
	byPath := map[string][]string{}
	ports := map[int]bool{}
	// Every entry served, a wildcard portal's included, logged by its
	// "*.<label>.<zone>" ("Proposed for phase P", P-C12).
	for _, se := range servedEntries(g) {
		if se.e.Socket != "" {
			byPath[se.e.Socket] = append(byPath[se.e.Socket], se.label())
		} else {
			ports[se.e.Port] = true
		}
	}
	found := make(map[string]string, len(byPath))
	for path := range byPath {
		o, w := sockpath.Open(path, p.own)
		if o != nil {
			o.Close()
		}
		found[path] = w
	}
	s := &p.sockets
	s.mu.Lock()
	next := make(map[string]socketWords, len(found))
	changed := len(found) != len(s.words)
	for path, w := range found {
		next[path] = socketWords{path: w, connect: s.words[path].connect}
		changed = changed || s.words[path].path != w
	}
	s.words = next
	for port := range s.ports {
		if !ports[port] {
			delete(s.ports, port)
		}
	}
	said := make(map[string]string)
	type change struct{ name, word string }
	var changes []change
	for path, ns := range byPath {
		for _, n := range ns {
			if s.said[n] != found[path] {
				changes = append(changes, change{n, found[path]})
			}
			said[n] = found[path]
		}
	}
	s.said = said
	s.mu.Unlock()
	if changed {
		p.nudgeReport()
	}
	for _, c := range changes {
		if c.word == grant.WordOK {
			p.log.Info("socket path passes", "name", c.name)
			continue
		}
		p.log.Warn("socket path refused", "name", c.name, "word", c.word)
	}
}

// socketRefused logs a connection to name's socket refused with word, at
// most once every busyLogEvery for the name, with how many were not logged
// before it, by now, the forwarder's clock. A name under a wildcard portal
// counts as its portal, and is logged as "*.<label>.<zone>" ("Proposed for
// phase P": the label is one name), so that invented names under it neither
// fill the gate nor the log.
func (p *portal) socketRefused(name names.Name, word string, now time.Time) {
	key, shown := p.logEntry(name)
	if due, unlogged := p.sockets.refusals.due(key, now); due {
		p.log.Warn("socket refused", "name", shown, "word", word, "not_logged", unlogged)
	}
}

// logEntry is the entry name's log lines count against, and how name is
// shown in them: under a wildcard portal the portal, as "*.<label>.<zone>";
// otherwise name itself.
func (p *portal) logEntry(name names.Name) (names.Name, string) {
	if d, ok := p.currentView().lookup(name); ok && d.e.Kind == grant.KindWildcard {
		if parent, ok := grant.Parent(name); ok {
			return parent, wildcardPrefix + parent.String()
		}
	}
	return name, name.String()
}

// socketDialer opens connections to sockets, each only after its path
// passed the rule, and records the word of each attempt.
type socketDialer struct {
	// own is what the rule knows of blue; nil refuses every connection.
	own *sockpath.Own
	// connectWait is how long a connection may take to open; zero means
	// defaultConnectWait.
	connectWait time.Duration
	// record, if set, is told of each attempt's word, by path.
	record func(path, word string)
}

// open is the rule of a connection to a socket (SPEC §6, "Proposed for
// phase N", N-25 and N-26), at every connection and before a byte is sent:
// the walk of path passes (sockpath.Open), and the file it opened takes
// the connection through /proc/self/fd within connectWait
// (sockpath.Opened.Connect). Every descriptor of the walk is closed before
// it returns. It returns the connection with nothing sent on it and
// grant.WordOK, or nil and the word.
func (s socketDialer) open(ctx context.Context, path string) (net.Conn, string) {
	c, word := s.connect(ctx, path)
	if s.record != nil {
		s.record(path, word)
	}
	return c, word
}

func (s socketDialer) connect(ctx context.Context, path string) (net.Conn, string) {
	if s.own == nil {
		return nil, grant.WordFailed
	}
	o, word := sockpath.Open(path, *s.own)
	if o == nil {
		return nil, word
	}
	defer o.Close()
	wait := s.connectWait
	if wait <= 0 {
		wait = defaultConnectWait
	}
	dctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	return o.Connect(dctx)
}

// socketDialer is the forwarder's socketDialer: blue's own facts, and the
// record of each attempt.
func (p *portal) socketDialer() socketDialer {
	return socketDialer{own: &p.own, record: p.recordConnect}
}
