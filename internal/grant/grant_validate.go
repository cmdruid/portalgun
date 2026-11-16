package grant

import (
	"crypto/sha256"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/signed"
)

func (g *Grant) validate() error {
	if g == nil {
		return invalid(ruleNil)
	}
	if err := checkFormat(g.Format); err != nil {
		return err
	}
	if g.OldestFormat < 1 || g.OldestFormat > g.Format {
		return invalid(ruleOldestFormat)
	}
	if !names.ValidLabel(g.Portal) {
		return invalid(rulePortal)
	}
	if !validKey(g.PortalKey) {
		return invalid(ruleKey)
	}
	zone, ok := tunnelZone(g.Tunnel)
	if !ok {
		return invalid(ruleTunnel)
	}
	if err := checkTimes(g.Serial, g.Signed, g.Expires); err != nil {
		return err
	}
	if g.Wildcard == "" && g.WildcardIssuer != "" {
		return invalid(ruleIssuerNoWild)
	}
	if g.WildcardIssuer != "" && !pairing.ValidAccount(g.WildcardIssuer) {
		return invalid(ruleIssuerForm)
	}
	var wzone names.Name
	if g.Wildcard == "" && g.WildcardAccount != nil {
		return invalid(ruleWildcardAcctNone)
	}
	if g.Wildcard != "" {
		switch {
		case g.WildcardAccount != nil:
			if err := validAccount(*g.WildcardAccount); err != nil {
				return err
			}
		case g.Format < 2:
			return invalid(ruleWildcardNoAcct)
		case g.WildcardIssuer == "":
			return invalid(ruleWildcardNoAcctIssuer)
		}
		if !names.ValidLabel(g.Wildcard) {
			return invalid(ruleWildcard)
		}
		if names.Reserved(g.Wildcard) {
			return invalid(ruleWildcardRsvd)
		}
		var err error
		wzone, err = names.Parse(g.Wildcard + "." + zone.String())
		if err != nil {
			return invalid(ruleWildcardZone)
		}
	}
	if g.Entries == nil {
		return invalid(ruleEntriesNil)
	}
	seen := make(map[string]bool)
	requests := make(map[string]bool)
	named := 0
	prev := ""
	for i := range g.Entries {
		e := &g.Entries[i]
		switch e.Kind {
		case KindStatic, KindFixed:
			named++
			if named > MaxNames {
				return invalid(ruleTooManyNames)
			}
			if err := validNamed(e, g.Format, g.Wildcard, zone, wzone); err != nil {
				return err
			}
			if e.Request != "" {
				if requests[e.Request] {
					return invalid(ruleEntryRequestDup)
				}
				requests[e.Request] = true
			}
			if g.WildcardIssuer != "" && e.Kind == KindFixed && !e.Door {
				return invalid(ruleIssuerDoorsOnly)
			}
			if i > 0 && e.Name < prev {
				return invalid(ruleOrder)
			}
			prev = e.Name
			if seen[e.Name] {
				return invalid(ruleNamesDup)
			}
			seen[e.Name] = true
		default:
			return invalid(ruleKind)
		}
	}
	return g.validCredentials()
}

// validCredentials checks the credentials g lists, and its
// CredentialsUntil (SPEC §6, "Proposed for phase N"). The entries' own
// fields have been checked.
func (g *Grant) validCredentials() error {
	listed := false
	for i := range g.Entries {
		listed = listed || g.Entries[i].Keys != nil || g.Entries[i].Links != nil
	}
	if g.Format < 2 {
		if g.CredentialsUntil != 0 || listed {
			return invalid(ruleCredentialsOld)
		}
		return nil
	}
	if cu := g.CredentialsUntil; cu != 0 && (cu <= g.Signed || cu > g.Expires || cu-g.Signed > CredentialWindow) {
		return invalid(ruleCredentialsUntil)
	}
	if listed && g.CredentialsUntil == 0 {
		return invalid(ruleCredentialsNoWindow)
	}
	ids, hashes := map[string]bool{}, map[string]bool{}
	seen := func(id, hash string) error {
		if ids[id] {
			return invalid(ruleCredentialIDDup)
		}
		if hashes[hash] {
			return invalid(ruleCredentialHashDup)
		}
		ids[id], hashes[hash] = true, true
		if len(ids) > MaxCredentials {
			return invalid(ruleCredentialsMany)
		}
		return nil
	}
	for i := range g.Entries {
		e := &g.Entries[i]
		if e.Keys != nil && !e.Mode.HasKey() {
			return invalid(ruleKeysPlace)
		}
		if e.Links != nil && !e.Mode.HasLink() {
			return invalid(ruleLinksPlace)
		}
		if len(e.Keys) > MaxKeysPerPortal {
			return invalid(ruleKeysMany)
		}
		if len(e.Links) > MaxLinksPerPortal {
			return invalid(ruleLinksMany)
		}
		for j, k := range e.Keys {
			if err := validKeyListed(k); err != nil {
				return err
			}
			if j > 0 && k.ID < e.Keys[j-1].ID {
				return invalid(ruleKeysOrder)
			}
			if err := seen(k.ID, k.Hash); err != nil {
				return err
			}
		}
		for j, l := range e.Links {
			if err := validLinkListed(l, g.Serial, g.Signed); err != nil {
				return err
			}
			if j > 0 && l.ID < e.Links[j-1].ID {
				return invalid(ruleLinksOrder)
			}
			if err := seen(l.ID, l.Hash); err != nil {
				return err
			}
		}
	}
	return nil
}

// validCredentialHash reports whether h is a credential's hash as a grant
// spells it: base64url without padding of exactly 32 bytes, in its one
// spelling.
func validCredentialHash(h string) bool {
	raw, ok := signed.DecodeText(h)
	return ok && len(raw) == sha256.Size
}

func validKeyListed(k Key) error {
	switch {
	case !lowerHex32(k.ID):
		return invalid(ruleCredentialID)
	case !validCredentialHash(k.Hash):
		return invalid(ruleCredentialHash)
	case k.Expires < 0:
		return invalid(ruleKeyExpires)
	case !ValidPayload(k.Payload):
		return invalid(rulePayload)
	}
	return nil
}

func validLinkListed(l Link, serial, signedAt int64) error {
	switch {
	case !lowerHex32(l.ID):
		return invalid(ruleCredentialID)
	case !validCredentialHash(l.Hash):
		return invalid(ruleCredentialHash)
	case l.Since < 1 || l.Since > serial:
		return invalid(ruleLinkSince)
	case l.Expires < 1:
		return invalid(ruleLinkExpires)
	case l.Expires-signedAt > CredentialWindow:
		return invalid(ruleLinkWindow)
	case l.Uses < 1 || l.Uses > MaxLinkUses:
		return invalid(ruleLinkUses)
	case l.Session < 1 || l.Session > MaxLinkSession:
		return invalid(ruleLinkSession)
	case l.Idle < 1 || l.Idle > l.Session:
		return invalid(ruleLinkIdle)
	case !ValidPayload(l.Payload):
		return invalid(rulePayload)
	}
	return nil
}

func validNamed(e *Entry, format int, wildcard string, zone, wzone names.Name) error {
	n, err := names.Parse(e.Name)
	if err != nil {
		if e.Kind == KindStatic {
			return invalid(ruleStaticName)
		}
		return invalid(ruleFixedName)
	}
	if e.Kind == KindStatic {
		l, ok := n.Below(zone)
		if !ok || len(l) != 1 {
			return invalid(ruleStaticName)
		}
		if names.Reserved(l[0]) {
			return invalid(ruleStaticRsvd)
		}
		if wildcard != "" && l[0] == wildcard {
			return invalid(ruleStaticWild)
		}
	} else {
		if wildcard == "" {
			return invalid(ruleFixedNoWild)
		}
		if l, ok := n.Below(wzone); !ok || len(l) != 1 {
			return invalid(ruleFixedName)
		}
	}
	if !e.Mode.Known() {
		return invalid(ruleMode)
	}
	if e.Socket != "" {
		if e.Port != 0 {
			return invalid(ruleDestOne)
		}
		if !ValidSocketPath(e.Socket) {
			return invalid(ruleSocketPath)
		}
	} else if e.Port < 1 || e.Port > 65535 {
		return invalid(rulePort)
	}
	if e.Mode.HasLink() != (e.Generation >= 1) {
		return invalid(ruleGeneration)
	}
	if e.Mode.HasKey() != (e.KeyGeneration >= 1) {
		return invalid(ruleKeyGeneration)
	}
	if err := validKeyFields(e); err != nil {
		return err
	}
	if e.Door && (e.Kind != KindFixed || !isDoorName(e.Name)) {
		return invalid(ruleDoor)
	}
	if err := validOwnFields(e, format); err != nil {
		return err
	}
	if e.Account != nil {
		if err := validAccount(*e.Account); err != nil {
			return err
		}
	}
	return nil
}

// validOwnFields checks the fields format 2 adds to a static or fixed entry:
// an account of its own on an unlisted entry, and a request id.
func validOwnFields(e *Entry, format int) error {
	if format < 2 {
		if e.Account != nil && e.Kind == KindFixed {
			return invalid(ruleFixedAccount)
		}
		if e.Request != "" {
			return invalid(ruleEntryRequestOld)
		}
		return nil
	}
	if e.Kind == KindFixed {
		switch {
		case e.Door && e.Account == nil:
			return invalid(ruleDoorNoAccount)
		case e.Door && e.Mode == ModeOpen:
			return invalid(ruleDoorOpen)
		case !e.Door && e.Account != nil:
			return invalid(ruleChosenAccount)
		}
	}
	if e.Request != "" {
		if !e.Door {
			return invalid(ruleEntryRequestPlace)
		}
		if !lowerHex32(e.Request) {
			return invalid(ruleRequestID)
		}
	}
	return nil
}

func isDoorName(name string) bool {
	n, err := names.Parse(name)
	if err != nil {
		return false
	}
	l := n.Labels()
	return len(l) > 0 && names.IsRandomLabel(l[0], names.DoorNameLen)
}

var routeMethods = []string{"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"}

func validKeyFields(e *Entry) error {
	if e.Mode.HasKey() != (e.Route != nil) {
		return invalid(ruleRoute)
	}
	if e.KeyMaxTTL < 0 || e.KeyMaxTTL > MaxKeyTTL || (e.KeyMaxTTL != 0 && !e.Mode.HasKey()) {
		return invalid(ruleKeyTTL)
	}
	return CheckRoute(e.Mode, e.Route)
}

// CheckRoute checks the route r of a name of mode m, as a grant's entry and
// a report's request hold it: present exactly when m.HasKey(); its Path is
// PlainPath; its Methods are from DELETE, GET, HEAD, OPTIONS, PATCH, POST,
// PUT in ascending order, none twice, at least one; its MaxBody is from 0 to
// MaxRouteBody. It returns nil or a wrapped ErrInvalid with a fixed text.
func CheckRoute(m Mode, r *Route) error {
	if m.HasKey() != (r != nil) {
		return invalid(ruleRoute)
	}
	if r == nil {
		return nil
	}
	if !PlainPath(r.Path) {
		return invalid(ruleRoutePath)
	}
	if len(r.Methods) == 0 {
		return invalid(ruleRouteMethods)
	}
	for i, m := range r.Methods {
		known := false
		for _, k := range routeMethods {
			known = known || m == k
		}
		if !known || (i > 0 && m <= r.Methods[i-1]) {
			return invalid(ruleRouteMethods)
		}
	}
	if r.MaxBody < 0 || r.MaxBody > MaxRouteBody {
		return invalid(ruleRouteBody)
	}
	return nil
}
