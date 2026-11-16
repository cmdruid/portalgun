package grant

import (
	"strings"

	"github.com/cmdruid/portalgun/internal/names"
)

// The rules a format-2 report's request adds to those of common.go.
const (
	ruleRequestSocketAccount = "request socket is not named after its account"
	ruleRequestDoorName      = "request name has the shape of an unlisted portal's"
)

// SocketNamedAfter reports whether a socket asked for may be asked for by
// the account of that name: the socket's name is exactly the account's, or
// the account's followed by "-" and at least one more character (`notes`,
// `notes-api`). It is the one rule for blue, the report's validation and
// the admin's judging of a request.
func SocketNamedAfter(socket, account string) bool {
	if account == "" {
		return false
	}
	if socket == account {
		return true
	}
	rest, ok := strings.CutPrefix(socket, account+"-")
	return ok && rest != ""
}

// DoorShaped reports whether name is a valid name whose first label has the
// shape of an unlisted portal's: 26 random characters. A request for a
// chosen name of that shape is refused, so a chosen name can never look
// unlisted and nobody learns whether such a portal exists.
func DoorShaped(name string) bool { return isDoorName(name) }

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
		if l.Links < 0 || l.Links > 256 || l.Sessions < 0 || l.Sessions > 1024 || l.Keys < 0 || l.Keys > MaxKeysPerName {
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
		if err := validRequest(&r.Requests[i], r.Format); err != nil {
			return err
		}
		if err := validAccount(q.Account); err != nil {
			return err
		}
		if r.Format >= 2 && q.Socket != "" && !SocketNamedAfter(q.Socket, q.Account.Name) {
			return invalid(ruleRequestSocketAccount)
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

// validRequest checks a request's name, destination, mode and route under
// the rules of format.
func validRequest(q *Request, format int) error {
	if format < 2 {
		if q.Socket != "" || q.Route != nil {
			return invalid(ruleRequestOld)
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
		return nil
	}
	if q.Name != "" {
		if _, err := names.Parse(q.Name); err != nil {
			return invalid(ruleRequestName)
		}
		if isDoorName(q.Name) {
			return invalid(ruleRequestDoorName)
		}
	}
	if q.Socket != "" {
		if q.Port != 0 {
			return invalid(ruleRequestDestOne)
		}
		if !ValidSocketName(q.Socket) {
			return invalid(ruleRequestSocket)
		}
	} else if q.Port < 1024 || q.Port > 65535 {
		return invalid(ruleRequestPort)
	}
	if !q.Mode.Known() {
		return invalid(ruleMode)
	}
	if q.Name == "" && q.Mode == ModeOpen {
		return invalid(ruleRequestUnlistedOpen)
	}
	// CheckRoute keeps a request's route within a request's limits, 256
	// bytes of path and 8 methods: a path has at most MaxRoutePath bytes and
	// there are seven known methods (TestRequestRouteLimits).
	return CheckRoute(q.Mode, q.Route)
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
		switch v.To.Kind {
		case DestPort:
			if v.To.Port < 1 || v.To.Port > 65535 || v.To.Socket != "" {
				return invalid(ruleDestPort)
			}
		case DestSocket:
			if v.To.Port != 0 || !ValidSocketName(v.To.Socket) {
				return invalid(ruleDestSocket)
			}
		default:
			return invalid(ruleDestKind)
		}
		if v.Owner != nil && (*v.Owner == 0 || *v.Owner == 65534) {
			return invalid(ruleOwnerUID)
		}
	}
	return nil
}

func (r *Report) validateMapped() error {
	if r.Mapped == nil {
		return invalid(ruleMappedNil)
	}
	if len(r.Mapped) > MaxMapped {
		return invalid(ruleMappedMany)
	}
	for i, m := range r.Mapped {
		if _, err := names.Parse(m.Name); err != nil {
			return invalid(ruleMappedName)
		}
		if i > 0 {
			if m.Name == r.Mapped[i-1].Name {
				return invalid(ruleMappedDup)
			}
			if m.Name < r.Mapped[i-1].Name {
				return invalid(ruleMappedOrder)
			}
		}
		if m.Port < MinBlockPort || m.Port > MaxBlockPort {
			return invalid(ruleMappedPort)
		}
		if err := validAccount(m.Owner); err != nil {
			return err
		}
	}
	return nil
}
