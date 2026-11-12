package grant

import (
	"github.com/cmdruid/portalgun/internal/names"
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
	var wzone names.Name
	if g.Wildcard != "" {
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
	sawRandom := false
	prev := ""
	for i := range g.Entries {
		e := &g.Entries[i]
		switch e.Kind {
		case KindStatic, KindFixed:
			if sawRandom {
				return invalid(ruleRandomLast)
			}
			if err := validNamed(e, g.Wildcard, zone, wzone); err != nil {
				return err
			}
			if i > 0 && e.Name < prev {
				return invalid(ruleOrder)
			}
			prev = e.Name
			if seen[e.Name] {
				return invalid(ruleNamesDup)
			}
			seen[e.Name] = true
		case KindRandom:
			if sawRandom {
				return invalid(ruleRandomTwo)
			}
			sawRandom = true
			if err := validRandom(e, g.Wildcard, wzone, seen); err != nil {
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
	if e.Mode != ModeOpen && e.Mode != ModeLink {
		return invalid(ruleMode)
	}
	if e.Port < 1 || e.Port > 65535 {
		return invalid(rulePort)
	}
	if (e.Mode == ModeLink) != (e.Generation >= 1) {
		return invalid(ruleGeneration)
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

func validRandom(e *Entry, wildcard string, wzone names.Name, seen map[string]bool) error {
	if wildcard == "" {
		return invalid(ruleRandomNoWild)
	}
	if e.Name != "" || e.Mode != "" || e.Port != 0 || e.Account != nil || e.Generation != 0 {
		return invalid(ruleRandomExtra)
	}
	if len(e.Names) == 0 {
		return invalid(ruleRandomEmpty)
	}
	for i, s := range e.Names {
		n, err := names.Parse(s)
		if err != nil {
			return invalid(ruleRandomName)
		}
		if l, ok := n.Below(wzone); !ok || len(l) != 1 {
			return invalid(ruleRandomName)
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
	if e.FirstPort < 1 || e.FirstPort > 65535 || e.LastPort < 1 || e.LastPort > 65535 || e.FirstPort > e.LastPort {
		return invalid(ruleRandomPorts)
	}
	return nil
}
