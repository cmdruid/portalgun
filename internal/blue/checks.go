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
	errGrantPortal = errors.New("blue: grant is for another portal key")
	errGrantTunnel = errors.New("blue: grant names another tunnel")
)

// checkStatement is the whole of blue's check of red's tunnel statement
// (SPEC §4, §10 "Tunnel handshake"): it opens as a Statement under admin,
// parses, names tunnel as its address, and names redKey, the key red proved
// in this handshake, as its key. Checks of time and serial are added here.
func checkStatement(envelope []byte, redKey, admin signed.PublicKey, tunnel names.Name) (*grant.Statement, error) {
	payload, err := signed.Open(signed.Statement, envelope, admin, grant.MaxStatement)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errStatementOpen, err)
	}
	st, err := grant.ParseStatement(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errStatementParse, err)
	}
	if tunnel.IsZero() || st.Tunnel != tunnel.String() {
		return nil, errStatementTunnel
	}
	if redKey.IsZero() || st.TunnelKey != redKey.String() {
		return nil, errStatementKey
	}
	return st, nil
}

// checkGrant is the whole of blue's check of a grant (SPEC §4): it opens as
// a Grant under admin, parses, carries portal, blue's own key, and names
// tunnel. Checks of time and serial are added here.
func checkGrant(envelope []byte, admin, portal signed.PublicKey, tunnel names.Name) (*grant.Grant, error) {
	payload, err := signed.Open(signed.Grant, envelope, admin, grant.MaxGrant)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errGrantOpen, err)
	}
	g, err := grant.ParseGrant(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errGrantParse, err)
	}
	if portal.IsZero() || g.PortalKey != portal.String() {
		return nil, errGrantPortal
	}
	if tunnel.IsZero() || g.Tunnel != tunnel.String() {
		return nil, errGrantTunnel
	}
	return g, nil
}

// servedInThisStep reports whether blue serves an entry in this step: static
// entries whose mode is open. Every other entry is treated as absent.
func servedInThisStep(e *grant.Entry) bool {
	return e != nil && e.Kind == grant.KindStatic && e.Mode == grant.ModeOpen
}

// lookupServed returns the entry of g that serves n, if blue serves it.
func lookupServed(g *grant.Grant, n names.Name) (*grant.Entry, bool) {
	e, ok := g.Lookup(n)
	if !ok || !servedInThisStep(e) {
		return nil, false
	}
	return e, true
}

// gate is the check at the handshake: the server name, exactly as the client
// sent it, must be a valid name (names.FromHandshake) that g serves.
func gate(serverName string, g *grant.Grant) (names.Name, *grant.Entry, bool) {
	n, err := names.FromHandshake(serverName)
	if err != nil {
		return names.Name{}, nil, false
	}
	e, ok := lookupServed(g, n)
	if !ok {
		return names.Name{}, nil, false
	}
	return n, e, true
}

// servedNames lists the names g serves in this step.
func servedNames(g *grant.Grant) []names.Name {
	if g == nil {
		return nil
	}
	var out []names.Name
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
		out = append(out, n)
	}
	return out
}
