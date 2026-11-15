package grant

import (
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/pairing"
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
		if g.WildcardAccount == nil {
			return invalid(ruleWildcardNoAcct)
		}
		if err := validAccount(*g.WildcardAccount); err != nil {
			return err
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
	leads := make(map[int]bool)
	sawRandom := false
	named := 0
	prev := ""
	for i := range g.Entries {
		e := &g.Entries[i]
		switch e.Kind {
		case KindStatic, KindFixed:
			if sawRandom {
				return invalid(ruleRandomLast)
			}
			named++
			if named > MaxNames {
				return invalid(ruleTooManyNames)
			}
			if err := validNamed(e, g.Wildcard, zone, wzone); err != nil {
				return err
			}
			if g.WildcardIssuer != "" && e.Kind == KindFixed && !e.Door {
				return invalid(ruleIssuerDoorsOnly)
			}
			if i > 0 && e.Name < prev {
				return invalid(ruleOrder)
			}
			prev = e.Name
			if e.Socket == "" {
				leads[e.Port] = true
			}
			if seen[e.Name] {
				return invalid(ruleNamesDup)
			}
			seen[e.Name] = true
		case KindRandom:
			if sawRandom {
				return invalid(ruleRandomTwo)
			}
			sawRandom = true
			if g.WildcardIssuer != "" {
				return invalid(ruleIssuerDoorsOnly)
			}
			if err := validRandom(e, g.Wildcard, wzone, seen, leads); err != nil {
				return err
			}
		default:
			return invalid(ruleKind)
		}
	}
	return nil
}

func validNamed(e *Entry, wildcard string, zone, wzone names.Name) error {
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
		if !ValidSocketName(e.Socket) {
			return invalid(ruleSocketName)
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
	if e.Account != nil && e.Kind == KindFixed {
		return invalid(ruleFixedAccount)
	}
	if e.Account != nil {
		if err := validAccount(*e.Account); err != nil {
			return err
		}
	}
	if e.Names != nil || e.FirstPort != 0 || e.LastPort != 0 {
		return invalid(ruleStaticExtra)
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
	r := e.Route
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

func validRandom(e *Entry, wildcard string, wzone names.Name, seen map[string]bool, leads map[int]bool) error {
	if wildcard == "" {
		return invalid(ruleRandomNoWild)
	}
	if e.Name != "" || e.Mode != "" || e.Port != 0 || e.Account != nil || e.Generation != 0 ||
		e.Socket != "" || e.KeyGeneration != 0 || e.Route != nil || e.KeyMaxTTL != 0 || e.Door {
		return invalid(ruleRandomExtra)
	}
	if len(e.Names) == 0 {
		return invalid(ruleRandomEmpty)
	}
	if len(e.Names) > MaxRandomNames {
		return invalid(ruleRandomMany)
	}
	for i, s := range e.Names {
		n, err := names.Parse(s)
		if err != nil {
			return invalid(ruleRandomName)
		}
		if l, ok := n.Below(wzone); !ok || len(l) != 1 {
			return invalid(ruleRandomName)
		} else if !names.IsRandomLabel(l[0], names.RandomNameLen) {
			return invalid(ruleRandomLabel)
		}
		if i > 0 && s <= e.Names[i-1] {
			return invalid(ruleRandomSorted)
		}
		if seen[s] {
			return invalid(ruleNamesDup)
		}
	}
	for _, s := range e.Names {
		seen[s] = true
	}
	if e.FirstPort < MinBlockPort || e.FirstPort > MaxBlockPort || e.LastPort < MinBlockPort || e.LastPort > MaxBlockPort || e.FirstPort > e.LastPort {
		return invalid(ruleRandomPorts)
	}
	if e.LastPort-e.FirstPort+1 > MaxPortBlock {
		return invalid(ruleRandomBlock)
	}
	for p := range leads {
		if p >= e.FirstPort && p <= e.LastPort {
			return invalid(ruleRandomLeads)
		}
	}
	return nil
}
