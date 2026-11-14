package blue

import (
	"slices"
	"strings"

	"github.com/cmdruid/portalgun/internal/grant"
)

// Overview is what `portal-blue names` shows (SPEC §9): the tunnel's state,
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
	// Port is the service's port on 127.0.0.1, or 0 for a random name,
	// which has a port block and no port of its own.
	Port int
	// Served is true if blue serves this kind of entry in this version.
	Served bool
	// CertificateExpires is when the certificate in hand that serves the
	// name expires, in seconds since 1970, or 0 if there is none valid now.
	// A name under the wildcard is served with the wildcard's certificate.
	CertificateExpires int64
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

// Overview returns the portal's tunnel state, grant in force and names as
// they now stand.
func (b *Blue) Overview() Overview {
	return b.impl.overview()
}

func (p *portal) overview() Overview {
	o := Overview{TunnelUp: p.up.Load(), Names: []NameState{}}
	g := p.inForce()
	if g == nil {
		return o
	}
	o.Grant = &GrantSummary{Serial: g.Serial, Signed: g.Signed, Expires: g.Expires}
	p.mu.Lock()
	certs := p.certs
	p.mu.Unlock()
	add := func(name string, e *grant.Entry, mode grant.Mode, port int, served bool) {
		ns := NameState{Name: name, Mode: mode, Port: port, Served: served}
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
			for _, n := range e.Names {
				add(n, e, grant.ModeOpen, 0, false)
			}
			continue
		}
		add(e.Name, e, e.Mode, e.Port, servedInThisStep(e))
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
