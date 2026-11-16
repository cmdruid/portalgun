package blue

import (
	"slices"
	"strings"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

// Overview is what `portal-blue portals` shows (SPEC §9): the tunnel's state,
// the grant in force, and each of its names.
type Overview struct {
	// TunnelUp is true while the tunnel is set up.
	TunnelUp bool
	// Grant is the grant in force, or nil if there is none: none accepted,
	// or the one accepted has expired by blue's time.
	Grant *GrantSummary
	// Names are the names of the grant in force, ascending.
	Names []NameState
	// Wildcard is the state of the wildcard's certificate, or nil if the
	// grant in force holds no wildcard.
	Wildcard *WildcardState
	// Self is the account number blue runs as: with root, one of the
	// accounts that may see a door name.
	Self uint32
	// Zone is the zone blue judges a request's name by (the tunnel's name
	// without its first label), or empty when the tunnel's name has none.
	Zone string
}

// GrantSummary identifies a grant. Times are seconds since 1970.
type GrantSummary struct {
	Serial  int64
	Signed  int64
	Expires int64
}

// NameState is one name of the grant in force.
type NameState struct {
	Name string
	// Mode is the entry's access mode; "open" for a random name.
	Mode grant.Mode
	// Port is the service's port on 127.0.0.1; for a random name, the port
	// it is mapped to, or 0 while it is not mapped.
	Port int
	// Served is true if blue serves the name now: a static or fixed name of
	// the grant, or a random name that is mapped while the account file can
	// be read. Whether a connection to its port is its owner's is judged
	// for each connection, not here.
	Served bool
	// CertificateExpires is when the certificate in hand that serves the
	// name expires, in seconds since 1970, or 0 if there is none valid now.
	// A name under the wildcard is served with the wildcard's certificate.
	CertificateExpires int64
	// Socket is the name of the socket the service is on, or empty when it
	// is on a port (Port).
	Socket string
	// Door is true if the entry is a door: a name that is not listed to
	// other accounts.
	Door bool
	// HasOwner says whether the entry has an owning account; OwnerUID is its
	// number, from the grant.
	HasOwner bool
	OwnerUID uint32
	// Request is the identifier of the request the entry was granted from
	// (grant.Entry.Request: an unlisted portal's), or empty. It is shown
	// only as RequestFor says.
	Request string
}

// RequestFor is the identifier of the request s was granted from, as the
// account numbered caller may see it, self being blue's own account: to
// root, to self and to the entry's owner, the same accounts that see an
// unlisted portal at all; empty to every other account, and when there is
// none. It is a pure function.
func (s NameState) RequestFor(caller, self uint32) string {
	if caller == 0 || caller == self || (s.HasOwner && s.OwnerUID == caller) {
		return s.Request
	}
	return ""
}

// WildcardState is the state of the wildcard's certificate. Times are
// seconds since 1970; zero means none.
type WildcardState struct {
	// Name is the certificate's name, "*.<label>.<zone>".
	Name string
	// CertificateExpires is when the certificate in hand expires, or 0 if
	// there is none valid now.
	CertificateExpires int64
	// LastAttempt is when an attempt to obtain or renew it last began.
	LastAttempt int64
	// Failures is how many attempts in a row have failed.
	Failures int
	// LastError is the last failure's cause, as one of blue's fixed texts.
	LastError string
}

// Overview returns the machine's tunnel state, grant in force and names as
// they now stand.
func (b *Blue) Overview() Overview {
	return b.impl.overview()
}

func (p *portal) overview() Overview {
	o := Overview{TunnelUp: p.up.Load(), Names: []NameState{}, Self: p.selfUID(), Zone: requestZone(p.cfg.TunnelName)}
	v := p.currentView()
	g := v.g
	if g == nil {
		return o
	}
	o.Grant = &GrantSummary{Serial: g.Serial, Signed: g.Signed, Expires: g.Expires}
	p.mu.Lock()
	certs := p.certs
	p.mu.Unlock()
	add := func(name string, e *grant.Entry, mode grant.Mode, port int, served bool) {
		ns := NameState{Name: name, Mode: mode, Port: port, Served: served, Socket: e.Socket, Door: e.Door, Request: e.Request}
		if a := g.Owner(e); a != nil {
			ns.HasOwner, ns.OwnerUID = true, a.UID
		}
		if certs != nil && served {
			if s, ok := subjectOf(g, e); ok {
				if t, ok := certs.expiry(s); ok {
					ns.CertificateExpires = t.Unix()
				}
			}
		}
		o.Names = append(o.Names, ns)
	}
	for i := range g.Entries {
		e := &g.Entries[i]
		if e.Kind == grant.KindRandom {
			for _, s := range e.Names {
				port, served := 0, false
				if n, err := names.Parse(s); err == nil {
					if d, ok := v.lookup(n); ok {
						port, served = d.port, true
					}
				}
				add(s, e, grant.ModeOpen, port, served)
			}
			continue
		}
		served := false
		if n, err := names.Parse(e.Name); err == nil {
			_, served = v.lookup(n)
		}
		add(e.Name, e, e.Mode, e.Port, served)
	}
	slices.SortFunc(o.Names, func(a, b NameState) int { return strings.Compare(a.Name, b.Name) })
	if s, ok := grantWildcard(g); ok {
		w := &WildcardState{Name: s.String()}
		if certs != nil {
			if t, ok := certs.expiry(s); ok {
				w.CertificateExpires = t.Unix()
			}
			a := certs.attempts(s)
			if !a.last.IsZero() {
				w.LastAttempt = a.last.Unix()
			}
			w.Failures, w.LastError = a.failures, a.lastError
		}
		o.Wildcard = w
	}
	return o
}
