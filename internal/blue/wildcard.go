package blue

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mholt/acmez/v3/acme"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// certSubject is what one certificate is for: a name of its own, or the
// wildcard under a label (SPEC §5: a wildcard grant is served with one
// certificate, "*.<label>.<zone>"). The "*" never enters a names.Name: a
// wildcard's subject holds "<label>.<zone>" and says it is the wildcard
// under it.
type certSubject struct {
	// name is the name; for a wildcard, "<label>.<zone>".
	name names.Name
	// wildcard is true for the certificate of every name one label under
	// name.
	wildcard bool
}

// wildcardPrefix is what begins the identifier of a wildcard certificate.
const wildcardPrefix = "*."

// nameSubject is the subject of a static name's certificate.
func nameSubject(n names.Name) certSubject { return certSubject{name: n} }

// wildcardSubject is the subject of the certificate for every name one
// label under base.
func wildcardSubject(base names.Name) certSubject { return certSubject{name: base, wildcard: true} }

// identifier is the subject as the certificate names it, as the authority
// and the certificate library know it: the name, or "*.<label>.<zone>".
func (s certSubject) identifier() string {
	if s.wildcard {
		return wildcardPrefix + s.name.String()
	}
	return s.name.String()
}

// String is identifier: it is what the logs and the alarm's lines show.
func (s certSubject) String() string { return s.identifier() }

// subjectFromIdentifier reads an identifier the certificate library gives:
// a valid name, or "*." and a valid name. Nothing else is a subject; in
// particular no "*" other than the first label of a wildcard.
func subjectFromIdentifier(id string) (certSubject, bool) {
	wild := strings.HasPrefix(id, wildcardPrefix)
	n, err := names.Parse(strings.TrimPrefix(id, wildcardPrefix))
	if err != nil {
		return certSubject{}, false
	}
	return certSubject{name: n, wildcard: wild}, true
}

// compareSubjects orders subjects by name, and a name's own certificate
// before the wildcard under it, as a report lists them.
func compareSubjects(a, b certSubject) int {
	if c := strings.Compare(a.name.String(), b.name.String()); c != 0 {
		return c
	}
	switch {
	case a.wildcard == b.wildcard:
		return 0
	case b.wildcard:
		return -1
	}
	return 1
}

// grantWildcard returns the subject of g's wildcard certificate, if g holds
// a wildcard: "<label>.<zone>".
func grantWildcard(g *grant.Grant) (certSubject, bool) {
	if g == nil || g.Wildcard == "" {
		return certSubject{}, false
	}
	z := g.Zone()
	if z.IsZero() {
		return certSubject{}, false
	}
	// A valid grant's label is valid; Parse again rather than trust it.
	base, err := names.Parse(g.Wildcard + "." + z.String())
	if err != nil {
		return certSubject{}, false
	}
	return wildcardSubject(base), true
}

// subjectOf returns the subject of the certificate that serves the entry e
// of g: a static name's own, for a fixed name the wildcard's, and for a
// wildcard portal "*.<label>.<zone>", its own ("Proposed for phase P",
// P-C9).
func subjectOf(g *grant.Grant, e *grant.Entry) (certSubject, bool) {
	if e == nil {
		return certSubject{}, false
	}
	switch e.Kind {
	case grant.KindStatic:
		n, err := names.Parse(e.Name)
		if err != nil {
			return certSubject{}, false
		}
		return nameSubject(n), true
	case grant.KindFixed:
		return grantWildcard(g)
	case grant.KindWildcard:
		n, err := names.Parse(e.Name)
		if err != nil {
			return certSubject{}, false
		}
		return wildcardSubject(n), true
	}
	return certSubject{}, false
}

// servedSubjects lists the certificates blue keeps for g: one for each
// static name it serves, one for each wildcard portal it serves
// ("Proposed for phase P", P-C9), and the wildcard's, if g holds one, from
// the moment it is granted (SPEC §5: requested when the wildcard is granted,
// never because a visitor arrived). A valid grant gives no subject twice: a
// wildcard portal's label is never the wildcard's.
func servedSubjects(g *grant.Grant) []certSubject {
	if g == nil {
		return nil
	}
	var out []certSubject
	for i := range g.Entries {
		e := &g.Entries[i]
		if e.Kind == grant.KindFixed || !servedInThisStep(e) {
			continue
		}
		if s, ok := subjectOf(g, e); ok && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if s, ok := grantWildcard(g); ok && !slices.Contains(out, s) {
		out = append(out, s)
	}
	return out
}

// issuerNamed returns the account a grant names for the wildcard
// certificate s: the grant's WildcardIssuer for the machine's wildcard, and
// a wildcard portal's own Issuer for its certificate ("Proposed for phase
// P", P-C9: the wildcard portal takes its issuer as the machine's wildcard
// does). It is "" (the first account) for anything else: a name's own
// certificate, or a subject g does not hold.
func issuerNamed(g *grant.Grant, s certSubject) string {
	if g == nil || !s.wildcard {
		return ""
	}
	if w, ok := grantWildcard(g); ok && w == s {
		return g.WildcardIssuer
	}
	for i := range g.Entries {
		e := &g.Entries[i]
		if e.Kind == grant.KindWildcard && e.Name == s.name.String() {
			return e.Issuer
		}
	}
	return ""
}

// wildcardSubjectOf returns the wildcard subject of g, the machine's
// wildcard or a wildcard portal's served now, whose identifier is id
// ("*.<label>.<zone>", in any case), and true; or false if g holds no such
// wildcard. It is what a DNS challenge may be presented for.
func wildcardSubjectOf(g *grant.Grant, id string) (certSubject, bool) {
	s, ok := subjectFromIdentifier(strings.ToLower(id))
	if !ok || !s.wildcard {
		return certSubject{}, false
	}
	for _, w := range servedSubjects(g) {
		if w == s {
			return w, true
		}
	}
	return certSubject{}, false
}

// certRoute is the rule that chooses, for a certificate in the library's
// cache, which configuration renews it: the one whose challenge is DNS for
// a certificate whose names are wildcards, the one whose challenge is
// TLS-ALPN for one whose names are not. A certificate with no names, or
// with both kinds, is neither's: blue never asks for one, and no challenge
// it has could renew it.
func certRoute(certNames []string) (wildcard bool, ok bool) {
	if len(certNames) == 0 {
		return false, false
	}
	wild, plain := false, false
	for _, n := range certNames {
		if strings.HasPrefix(n, wildcardPrefix) {
			wild = true
		} else {
			plain = true
		}
	}
	if wild && plain {
		return false, false
	}
	return wild, true
}

// issuerChoice is the account the wildcard's certificate is issued under.
type issuerChoice int

const (
	// issuerFirst: the machine's own, first account, at the authority chosen
	// at setup (magic.dnsCfg).
	issuerFirst issuerChoice = iota
	// issuerSecond: the second account, at the second authority
	// (SetupWildcard; magic.wildCfg).
	issuerSecond
	// issuerNone: an account blue does not hold. No order is placed.
	issuerNone
)

// chooseWildcardIssuer is the rule (SPEC §6, "The consumer's certificate")
// that chooses, from the grant's wildcard issuer named, the account the
// wildcard's certificate is issued under, given the addresses of blue's
// first account and of its second ("" if it has none): none named is the
// first account, as before the second existed; the second's address is the
// second; the first's address is the first; and anything else, an account
// blue does not hold, is none at all.
func chooseWildcardIssuer(named, first, second string) issuerChoice {
	switch {
	case named == "":
		return issuerFirst
	case second != "" && named == second:
		return issuerSecond
	case first != "" && named == first:
		return issuerFirst
	}
	return issuerNone
}

// The reasons a wildcard's challenge is not presented. Each is a fixed text,
// and none holds the value.
var (
	errChallengeNoTunnel    = errors.New("blue: no tunnel to send the challenge on")
	errChallengeNotGranted  = errors.New("blue: the grant in force does not hold this wildcard")
	errChallengeValue       = errors.New("blue: the challenge value is not in the accepted form")
	errChallengeNotServed   = errors.New("blue: red did not confirm the challenge value in time")
	errChallengeTunnelEnded = errors.New("blue: the tunnel ended before red confirmed the challenge value")
)

// defaultChallengeWait is how long blue waits for red to confirm that a
// challenge value is served (SPEC §8, "Proposed for the first wildcard").
const defaultChallengeWait = 10 * time.Second

// challengePoll is the longest blue waits at once, while it waits for red's
// confirmation, before it looks at the steady clock again.
const challengePoll = 100 * time.Millisecond

// challengeWaits holds the challenge values blue waits for red to confirm,
// each with the channel that is closed when red does.
type challengeWaits struct {
	mu   sync.Mutex
	vals map[string]*challengeWait
}

type challengeWait struct {
	done    chan struct{}
	closed  bool
	waiters int
}

// wait registers a wait for value, and returns the channel closed when red
// confirms it and the function that ends the wait.
func (c *challengeWaits) wait(value string) (<-chan struct{}, func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.vals == nil {
		c.vals = make(map[string]*challengeWait)
	}
	w := c.vals[value]
	if w == nil {
		w = &challengeWait{done: make(chan struct{})}
		c.vals[value] = w
	}
	w.waiters++
	return w.done, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		w.waiters--
		if w.waiters == 0 && c.vals[value] == w {
			delete(c.vals, value)
		}
	}
}

// served is told of red's challenge-served for value. A value nobody waits
// for is ignored.
func (c *challengeWaits) served(value string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if w := c.vals[value]; w != nil && !w.closed {
		w.closed = true
		close(w.done)
	}
}

// challengeSolver is the certificate library's solver for the wildcard's
// DNS challenge (an acmez.Solver). It does no DNS of its own: Present hands
// the value to red up the tunnel and returns only once red has confirmed it
// is served, so that the authority is asked to look only then (SPEC §5).
// It has no Wait method, so the library makes no propagation check of its
// own: no DNS question, no listener.
type challengeSolver struct {
	p *portal
	// send sends m on tb; nil means tb.Send. A test's.
	send func(ctx context.Context, tb *tunnel.Blue, m tunnel.Message) error
}

// Present sends the challenge's value to red and waits for red's
// challenge-served for that value, up to Config.ChallengeWait on blue's
// steady clock. It fails at once if no tunnel is up or the grant in force
// does not hold the challenge's wildcard. If the tunnel ends while it waits
// it goes on waiting, within the same limit, for the next one, and sends the
// value again on it (red keeps values in memory only, and forgets them with
// the tunnel); at the limit the library's retry takes over. The value is
// never logged.
func (s challengeSolver) Present(ctx context.Context, chal acme.Challenge) error {
	p := s.p
	// Any wildcard of the grant in force: the machine's, or a wildcard
	// portal's ("Proposed for phase P", P-C9).
	// The authorization's identifier is the name under the "*", with or
	// without it.
	want, ok := wildcardSubjectOf(p.inForce(), wildcardPrefix+strings.TrimPrefix(strings.ToLower(chal.Identifier.Value), wildcardPrefix))
	if !ok {
		p.log.Warn("challenge not sent", "reason", "the grant in force does not hold this wildcard")
		return errChallengeNotGranted
	}
	value := chal.DNS01KeyAuthorization()
	if len(value) != tunnel.ValueLength {
		return errChallengeValue
	}
	tb := p.tun.Load()
	if tb == nil {
		p.log.Warn("challenge not sent", "reason", "no tunnel")
		return errChallengeNoTunnel
	}
	limit := p.cfg.certTimes().challengeWait
	start := p.clock.Elapsed()
	// The wait is registered before the value is sent, so that a
	// confirmation that comes at once is not missed. It is kept across
	// tunnels: it is for the value, not for the tunnel it was sent on.
	done, end := p.challenges.wait(value)
	defer end()
	m := tunnel.Message{Type: tunnel.TypeChallenge, Value: value}
	sendOn := s.send
	if sendOn == nil {
		sendOn = func(ctx context.Context, tb *tunnel.Blue, m tunnel.Message) error { return tb.Send(ctx, m) }
	}
	// Each send is given what is left of the one wait, so that a send
	// that never completes cannot lengthen it.
	send := func(tb *tunnel.Blue) error {
		left := limit - (p.clock.Elapsed() - start)
		if left <= 0 {
			return context.DeadlineExceeded
		}
		sctx, cancel := context.WithTimeout(ctx, left)
		defer cancel()
		return sendOn(sctx, tb, m)
	}
	if err := send(tb); err != nil {
		p.log.Warn("challenge not sent", "reason", "the tunnel did not take it")
		return errChallengeTunnelEnded
	}
	p.log.Info("challenge sent to red", "wildcard", want.String())
	// cur is the tunnel the value was last sent on, while it is up, and nil
	// from when it ended; last is the last one that ended, which is not
	// sent on again.
	cur, last := tb, (*tunnel.Blue)(nil)
	for {
		left := limit - (p.clock.Elapsed() - start)
		if left <= 0 {
			p.log.Warn("challenge not confirmed by red in time", "wildcard", want.String())
			if cur == nil {
				return errChallengeTunnelEnded
			}
			return errChallengeNotServed
		}
		var gone <-chan struct{}
		if cur != nil {
			gone = cur.Done()
		} else if next := p.tun.Load(); next != nil && next != last {
			// The tunnel came back while the order is pending (SPEC §8):
			// red forgot the value with the old tunnel, so it is sent
			// again, and red's confirmation of it awaited.
			if err := send(next); err != nil {
				last = next
			} else {
				p.log.Info("challenge sent to red", "wildcard", want.String())
				cur = next
				continue
			}
		}
		t := time.NewTimer(min(left, challengePoll))
		select {
		case <-done:
			t.Stop()
			p.log.Info("challenge confirmed by red", "wildcard", want.String())
			return nil
		case <-gone:
			t.Stop()
			p.log.Warn("challenge not confirmed by red", "reason", "the tunnel ended")
			cur, last = nil, cur
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// CleanUp withdraws the challenge's value from red, on the tunnel now up if
// there is one; red also drops it when that tunnel ends, and after ten
// minutes. It returns quickly, as the library requires: the send is bounded
// by Config.SendTimeout.
func (s challengeSolver) CleanUp(ctx context.Context, chal acme.Challenge) error {
	p := s.p
	value := chal.DNS01KeyAuthorization()
	if len(value) != tunnel.ValueLength {
		return nil
	}
	tb := p.tun.Load()
	if tb == nil {
		return nil
	}
	// The library may call this with the order's context already ended; the
	// withdrawal is sent all the same.
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.cfg.sendTimeout())
	defer cancel()
	if err := tb.Send(sctx, tunnel.Message{Type: tunnel.TypeChallengeWithdraw, Value: value}); err != nil {
		p.log.Warn("challenge not withdrawn", "reason", "the tunnel did not take it")
	}
	return nil
}
