package grant

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"

	"github.com/cmdruid/portalgun/internal/signed"
)

const (
	pushedHead  = `{"format":`
	pushedStmt  = `,"statement":`
	pushedGrant = `,"grants":[`
	pushedTail  = `]}`
)

func buildPushed(format int, statement []byte, grants [][]byte, limit int) ([]byte, error) {
	f := strconv.Itoa(format)
	n := len(pushedHead) + len(f) + len(pushedStmt) + len(statement) + len(pushedGrant) + len(pushedTail)
	for _, g := range grants {
		n += len(g) + 1
		if n > limit {
			return nil, ErrSize
		}
	}
	if n > limit {
		return nil, ErrSize
	}
	out := make([]byte, 0, n)
	out = append(out, pushedHead...)
	out = append(out, f...)
	out = append(out, pushedStmt...)
	out = append(out, statement...)
	out = append(out, pushedGrant...)
	for i, g := range grants {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, g...)
	}
	out = append(out, pushedTail...)
	return out, nil
}

type pushedFile struct {
	Format    int               `json:"format"`
	Statement json.RawMessage   `json:"statement"`
	Grants    []json.RawMessage `json:"grants"`
}

func openPushed(file []byte, adminKey, redKey signed.PublicKey) (*Pushed, error) {
	if len(file) > MaxPushed {
		return nil, ErrSize
	}
	if len(file) == 0 || file[0] != '{' {
		return nil, ErrSpelling
	}
	var pf pushedFile
	dec := json.NewDecoder(bytes.NewReader(file))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pf); err != nil {
		return nil, ErrSpelling
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrSpelling
	}
	if pf.Grants == nil {
		return nil, ErrSpelling
	}
	raw := make([][]byte, len(pf.Grants))
	for i, g := range pf.Grants {
		raw[i] = g
	}
	rebuilt, err := buildPushed(pf.Format, pf.Statement, raw, MaxPushed)
	if err != nil || !bytes.Equal(rebuilt, file) {
		return nil, ErrSpelling
	}
	if err := checkFormat(pf.Format); err != nil {
		return nil, err
	}
	stmtEnv := append([]byte(nil), pf.Statement...)
	payload, err := signed.Open(signed.Statement, stmtEnv, adminKey, MaxStatement)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStatement, err)
	}
	st, err := ParseStatement(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStatement, err)
	}
	if st.TunnelKey != redKey.String() {
		return nil, fmt.Errorf("%w: %w", ErrStatement, invalid(ruleStmtKey))
	}
	out := &Pushed{Statement: st, StatementEnvelope: stmtEnv, StatementPayload: payload, Grants: []PushedGrant{}, Rejected: []Rejected{}}
	taken := make(map[string]bool)
	held := make(map[string]bool) // every name and wildcard an accepted grant holds
	for i, g := range pf.Grants {
		env := append([]byte(nil), g...)
		gp, err := signed.Open(signed.Grant, env, adminKey, MaxGrant)
		var gr *Grant
		if err == nil {
			gr, err = ParseGrant(gp)
		}
		if err == nil && gr.Tunnel != st.Tunnel {
			err = ErrOtherTunnel
		}
		if err == nil && taken[gr.PortalKey] {
			err = ErrPortalKeyTaken
		}
		var claims []string
		if err == nil {
			claims = gr.claims()
			for _, c := range claims {
				if held[c] {
					err = ErrNameHeld
					break
				}
			}
		}
		if err != nil {
			out.Rejected = append(out.Rejected, Rejected{Index: i, Err: err})
			continue
		}
		taken[gr.PortalKey] = true
		for _, c := range claims {
			held[c] = true
		}
		out.Grants = append(out.Grants, PushedGrant{Grant: gr, Envelope: env, Hash: Hash(gp)})
	}
	return out, nil
}

// claims lists what a valid grant holds that no other grant may: each of its
// entries' names, a wildcard portal's "<label>.<zone>" among them ("Proposed
// for phase P", P-C4), and its wildcard, written as the name
// "<label>.<zone>". A static name, a wildcard portal's label and a machine
// wildcard's label can never be the same word (SPEC §5), which writing each
// that way also catches across grants.
func (g *Grant) claims() []string {
	var out []string
	if g.Wildcard != "" {
		out = append(out, g.Wildcard+"."+g.Zone().String())
	}
	for i := range g.Entries {
		e := &g.Entries[i]
		out = append(out, e.Name)
	}
	return out
}
