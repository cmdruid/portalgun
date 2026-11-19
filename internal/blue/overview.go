package blue

import (
	"slices"
	"strings"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

// Overview is the state of the running service as the end-to-end and unit
// tests observe it: the tunnel's state, the grant in force, and each of its
// names. No program reads it: what a machine serves is read with
// `portalgun status`.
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
	// Access is the entry's access: open or restricted.
	Access grant.Access
	// Port is the service's port on 127.0.0.1.
	Port int
	// Served is true if blue serves the name now.
	Served bool
	// CertificateExpires is when the certificate in hand that serves the
	// name expires, in seconds since 1970, or 0 if there is none valid now.
	// A name under the wildcard is served with the wildcard's certificate.
	CertificateExpires int64
	// Socket is the name of the socket the service is on, or empty when it
	// is on a port (Port).
	Socket string
	// Unlisted is true if the entry is unlisted.
	Unlisted bool
	// Wildcard is true for a wildcard portal ("Proposed for phase P",
	// P-C12): Name is its "<label>.<zone>", and blue serves every name one
	// label under it, with its certificate "*.<label>.<zone>".
	Wildcard bool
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
// Only tests read it: the tests of blue and test/e2e.
func (b *Blue) Overview() Overview {
	return b.impl.overview()
}

func (p *portal) overview() Overview {
	o := Overview{TunnelUp: p.up.Load(), Names: []NameState{}}
	v := p.currentView()
	g := v.g
	if g == nil {
		return o
	}
	o.Grant = &GrantSummary{Serial: g.Serial, Signed: g.Signed, Expires: g.Expires}
	p.mu.Lock()
	certs := p.certs
	p.mu.Unlock()
	for i := range g.Entries {
		e := &g.Entries[i]
		served := false
		if e.Kind == grant.KindWildcard {
			// A wildcard portal serves the names under it, never its own.
			served = servedInThisStep(e)
		} else if n, err := names.Parse(e.Name); err == nil {
			_, served = v.lookup(n)
		}
		ns := NameState{Name: e.Name, Access: e.Access, Port: e.Port, Served: served, Socket: e.Socket, Unlisted: e.Unlisted, Wildcard: e.Kind == grant.KindWildcard}
		if certs != nil && served {
			if s, ok := subjectOf(g, e); ok {
				if t, ok := certs.expiry(s); ok {
					ns.CertificateExpires = t.Unix()
				}
			}
		}
		o.Names = append(o.Names, ns)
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
