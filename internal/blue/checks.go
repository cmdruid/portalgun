package blue

import (
	"errors"
	"fmt"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
)

// The reasons a statement or a grant is refused. Each is a fixed text; an
// error may wrap the signed or grant package's own refusal, which holds no
// input either.
var (
	errStatementOpen   = errors.New("blue: statement does not open under the admin key")
	errStatementParse  = errors.New("blue: statement does not parse")
	errStatementTunnel = errors.New("blue: statement names another tunnel")
	errStatementKey    = errors.New("blue: statement names another key than the one red proved")

	errGrantOpen   = errors.New("blue: grant does not open under the admin key")
	errGrantParse  = errors.New("blue: grant does not parse")
	errGrantPortal = errors.New("blue: grant is for another machine key")
	errGrantTunnel = errors.New("blue: grant names another tunnel")
)

// checkStatement is the whole of blue's judgement of red's tunnel statement
// (SPEC §4, §10 "Tunnel handshake"): it opens as a Statement under admin,
// parses, names tunnel as its address, names redKey, the key red proved in
// this handshake, as its key, and passes grant.AcceptStatement against held,
// the statement blue last accepted, at now, blue's time. It returns the
// statement, what to remember of it, and its serial number, which is set
// whenever the payload parsed, refused or not.
func checkStatement(envelope []byte, redKey, admin signed.PublicKey, tunnel names.Name, held grant.Accepted, now int64) (*grant.Statement, grant.Accepted, int64, error) {
	payload, err := signed.Open(signed.Statement, envelope, admin, grant.MaxStatement)
	if err != nil {
		return nil, held, 0, fmt.Errorf("%w: %w", errStatementOpen, err)
	}
	st, err := grant.ParseStatement(payload)
	if err != nil {
		return nil, held, 0, fmt.Errorf("%w: %w", errStatementParse, err)
	}
	if tunnel.IsZero() || st.Tunnel != tunnel.String() {
		return nil, held, st.Serial, errStatementTunnel
	}
	if redKey.IsZero() || st.TunnelKey != redKey.String() {
		return nil, held, st.Serial, errStatementKey
	}
	next, err := grant.AcceptStatement(st, payload, held, now)
	if err != nil {
		return nil, held, st.Serial, err
	}
	return st, next, st.Serial, nil
}

// checkGrant is the whole of blue's judgement of a grant (SPEC §4): it opens
// as a Grant under admin, parses, carries machine, blue's own key, names
// tunnel, leads to no port unless allowPorts (grant.CheckSocketsOnly: the
// eleventh rule of a machine set up without --allow-ports, "Proposed for
// phase P", D-3; the whole grant is refused), and passes grant.AcceptGrant
// against held, the grant blue last accepted, at now, blue's time. It
// returns the grant, what to remember of it, and its serial number, which
// is set whenever the payload parsed, refused or not.
func checkGrant(envelope []byte, admin, portal signed.PublicKey, tunnel names.Name, held grant.Accepted, now int64, allowPorts bool) (*grant.Grant, grant.Accepted, int64, error) {
	payload, err := signed.Open(signed.Grant, envelope, admin, grant.MaxGrant)
	if err != nil {
		return nil, held, 0, fmt.Errorf("%w: %w", errGrantOpen, err)
	}
	g, err := grant.ParseGrant(payload)
	if err != nil {
		return nil, held, 0, fmt.Errorf("%w: %w", errGrantParse, err)
	}
	if portal.IsZero() || g.PortalKey != portal.String() {
		return nil, held, g.Serial, errGrantPortal
	}
	if tunnel.IsZero() || g.Tunnel != tunnel.String() {
		return nil, held, g.Serial, errGrantTunnel
	}
	if !allowPorts {
		if err := grant.CheckSocketsOnly(g); err != nil {
			return nil, held, g.Serial, err
		}
	}
	next, err := grant.AcceptGrant(g, payload, held, now)
	if err != nil {
		return nil, held, g.Serial, err
	}
	return g, next, g.Serial, nil
}

// reason returns the fixed text recorded and logged for a refusal: for an
// acceptance rule the rule's own text, otherwise one of blue's own per cause.
// It never holds anything taken from the input, and is at most 100 printable
// ASCII bytes.
func reason(err error) string {
	for _, rule := range []error{
		grant.ErrLifetime, grant.ErrFuture, grant.ErrExpired, grant.ErrSerialAhead,
		grant.ErrSerialLower, grant.ErrSerialReused, grant.ErrSocketsOnly,
	} {
		if errors.Is(err, rule) {
			return rule.Error()
		}
	}
	switch {
	case errors.Is(err, errStatementOpen), errors.Is(err, errGrantOpen):
		return "does not open under the admin key"
	case errors.Is(err, errStatementParse), errors.Is(err, errGrantParse):
		return "does not parse"
	case errors.Is(err, errGrantPortal):
		return "not for this portal"
	case errors.Is(err, errStatementTunnel), errors.Is(err, errGrantTunnel):
		return "names another tunnel"
	case errors.Is(err, errStatementKey):
		return "names another key than the one red proved"
	}
	return "refused"
}

// servedInThisStep reports whether blue serves an entry by the grant alone:
// static entries, and fixed names under the wildcard, open or restricted,
// and wildcard portals, open only ("Proposed for phase P", P-C9), whose
// destination is a port or a socket. A restricted portal gets its
// certificate as an open one does; what differs is its request path
// (handler.ServeHTTP). A fixed name is served with the wildcard's
// certificate, and a name under a wildcard portal with that portal's
// (subjectOf).
func servedInThisStep(e *grant.Entry) bool {
	if e == nil {
		return false
	}
	switch e.Kind {
	case grant.KindStatic, grant.KindFixed:
		return e.Access.Known()
	case grant.KindWildcard:
		// A valid grant's wildcard portal is open; one that is not is never
		// served, so that no credential rule is ever skipped for it.
		return e.Access == grant.AccessOpen
	}
	return false
}

// lookupServed returns the entry of g that serves n (grant.Grant.Lookup,
// the one rule red and blue share: an exact static or fixed name, else a
// wildcard portal exactly one label above n), if blue serves it by the
// grant alone (servedInThisStep).
func lookupServed(g *grant.Grant, n names.Name) (*grant.Entry, bool) {
	e, ok := g.Lookup(n)
	if !ok || !servedInThisStep(e) {
		return nil, false
	}
	return e, true
}

// gate is the check at the handshake: the server name, exactly as the client
// sent it, must be a valid name (names.FromHandshake) that v serves
// (view.lookup), with a certificate blue keeps for v's grant (subjectOf). It
// returns the name, where it leads and the subject of the certificate that
// serves it. A name under the wildcard that is not fixed, and a deeper name,
// fail here as any name not served does.
func gate(serverName string, v view) (names.Name, dest, certSubject, bool) {
	n, err := names.FromHandshake(serverName)
	if err != nil {
		return names.Name{}, dest{}, certSubject{}, false
	}
	d, ok := v.lookup(n)
	if !ok {
		return names.Name{}, dest{}, certSubject{}, false
	}
	s, ok := subjectOf(v.g, d.e)
	if !ok {
		return names.Name{}, dest{}, certSubject{}, false
	}
	return n, d, s, true
}

// servedNames lists the static and fixed names g serves by itself: the
// exact names. A wildcard portal holds no name it serves itself
// (servedEntries lists it).
func servedNames(g *grant.Grant) []names.Name {
	if g == nil {
		return nil
	}
	var out []names.Name
	for i := range g.Entries {
		e := &g.Entries[i]
		if e.Kind == grant.KindWildcard || !servedInThisStep(e) {
			continue
		}
		// A valid grant's names are valid; Parse again rather than trust it.
		n, err := names.Parse(e.Name)
		if err != nil {
			continue
		}
		out = append(out, n)
	}
	return out
}

// servedEntry is an entry of a grant that blue serves, with the name it is
// reported and walked under: a static or fixed entry's name, or a wildcard
// portal's "<label>.<zone>" ("Proposed for phase P", P-C12).
type servedEntry struct {
	name names.Name
	e    *grant.Entry
}

// servedEntries lists the entries g serves by itself (servedInThisStep), in
// the grant's order: each static and fixed name, and each wildcard portal.
func servedEntries(g *grant.Grant) []servedEntry {
	if g == nil {
		return nil
	}
	var out []servedEntry
	for i := range g.Entries {
		e := &g.Entries[i]
		if !servedInThisStep(e) {
			continue
		}
		// A valid grant's names are valid; Parse again rather than trust it.
		n, err := names.Parse(e.Name)
		if err != nil {
			continue
		}
		out = append(out, servedEntry{name: n, e: e})
	}
	return out
}

// label returns how a served entry is named in the log and the alarm's
// lines: its name, or "*.<label>.<zone>" for a wildcard portal.
func (s servedEntry) label() string {
	if s.e.Kind == grant.KindWildcard {
		return wildcardPrefix + s.name.String()
	}
	return s.name.String()
}
