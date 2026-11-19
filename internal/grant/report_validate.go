package grant

import (
	"github.com/cmdruid/portalgun/internal/names"
)

func (r *Report) validateCertificates() error {
	if r.Certificates == nil {
		return invalid(ruleCertsNil)
	}
	if len(r.Certificates) > MaxCertificates {
		return invalid(ruleCertsMany)
	}
	for i, c := range r.Certificates {
		if _, err := names.Parse(c.Name); err != nil {
			return invalid(ruleCertName)
		}
		if c.NotAfter < 0 || c.LastAttempt < 0 || c.Failures < 0 || c.Failures > 1_000_000 {
			return invalid(ruleCertNumber)
		}
		if len(c.LastError) > 200 || !printable(c.LastError) {
			return invalid(ruleCertError)
		}
		if i == 0 {
			continue
		}
		p := r.Certificates[i-1]
		switch {
		case c.Name == p.Name && c.Wildcard == p.Wildcard:
			return invalid(ruleCertDup)
		case c.Name < p.Name, c.Name == p.Name && !c.Wildcard && p.Wildcard:
			return invalid(ruleCertOrder)
		}
	}
	return nil
}

func (r *Report) validateLinks() error {
	if r.Links == nil {
		return invalid(ruleLinksNil)
	}
	if len(r.Links) > MaxLinks {
		return invalid(ruleLinksReported)
	}
	for i, l := range r.Links {
		if !lowerHex32(l.ID) {
			return invalid(ruleLinkRowID)
		}
		if l.Used < 0 || l.Used > MaxLinkUses || l.Sessions < 0 || l.Sessions > MaxSessionsPerName {
			return invalid(ruleLinkCount)
		}
		if i > 0 {
			if l.ID == r.Links[i-1].ID {
				return invalid(ruleLinkDup)
			}
			if l.ID < r.Links[i-1].ID {
				return invalid(ruleLinkOrder)
			}
		}
	}
	if r.LinksFrom < 0 {
		return invalid(ruleLinksFrom)
	}
	return nil
}

func lowerHex32(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (r *Report) validateServed() error {
	if r.Served == nil {
		return invalid(ruleServedNil)
	}
	if len(r.Served) > MaxServed {
		return invalid(ruleServedMany)
	}
	for i, v := range r.Served {
		if _, err := names.Parse(v.Name); err != nil {
			return invalid(ruleServedName)
		}
		if i > 0 {
			if v.Name == r.Served[i-1].Name {
				return invalid(ruleServedDup)
			}
			if v.Name < r.Served[i-1].Name {
				return invalid(ruleServedOrder)
			}
		}
		switch {
		case (v.Socket != "") == (v.Port != 0):
			return invalid(ruleServedDest)
		case v.Socket == "" && (v.Port < 1 || v.Port > 65535):
			return invalid(ruleServedPort)
		case v.Socket != "" && !ValidSocketPath(v.Socket):
			return invalid(ruleServedSocket)
		case (v.Socket != "") != (v.Path != ""):
			return invalid(ruleServedPath)
		case v.Path != "" && !PathWord(v.Path):
			return invalid(ruleStateWord)
		case v.Connect != "" && v.Socket != "" && !SocketConnectWord(v.Connect):
			return invalid(ruleStateWord)
		case v.Connect != "" && v.Socket == "" && !PortConnectWord(v.Connect):
			return invalid(ruleStateWord)
		}
	}
	return nil
}
