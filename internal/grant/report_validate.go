package grant

import "github.com/cmdruid/portalgun/internal/names"

func (r *Report) validateCertificates() error {
	if r.Certificates == nil {
		return invalid(ruleCertsNil)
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
	for i, l := range r.Links {
		if _, err := names.Parse(l.Name); err != nil {
			return invalid(ruleLinkName)
		}
		if l.Links < 0 || l.Links > 256 || l.Sessions < 0 || l.Sessions > 1024 {
			return invalid(ruleLinkCount)
		}
		if i > 0 {
			if l.Name == r.Links[i-1].Name {
				return invalid(ruleLinkDup)
			}
			if l.Name < r.Links[i-1].Name {
				return invalid(ruleLinkOrder)
			}
		}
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

func (r *Report) validateRequests() error {
	if r.Requests == nil {
		return invalid(ruleRequestsNil)
	}
	if len(r.Requests) > 16 {
		return invalid(ruleRequestsMany)
	}
	perUID := make(map[uint32]int)
	for i, q := range r.Requests {
		if !lowerHex32(q.ID) {
			return invalid(ruleRequestID)
		}
		if i > 0 {
			if q.ID == r.Requests[i-1].ID {
				return invalid(ruleRequestDup)
			}
			if q.ID < r.Requests[i-1].ID {
				return invalid(ruleRequestOrder)
			}
		}
		if _, err := names.Parse(q.Name); err != nil {
			return invalid(ruleRequestName)
		}
		if q.Port < 1024 || q.Port > 65535 {
			return invalid(ruleRequestPort)
		}
		if q.Mode != ModeOpen && q.Mode != ModeLink {
			return invalid(ruleRequestMode)
		}
		if err := validAccount(q.Account); err != nil {
			return err
		}
		if q.Made < 1 {
			return invalid(ruleRequestMade)
		}
		perUID[q.Account.UID]++
		if perUID[q.Account.UID] > 4 {
			return invalid(ruleRequestUID)
		}
	}
	return nil
}
