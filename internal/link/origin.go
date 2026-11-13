package link

import "github.com/cmdruid/portalgun/internal/names"

// Marks are the header lines by which a browser says where a request came
// from, exactly as received: nil if the header is absent, one string for
// each line otherwise. Nothing is trimmed, split or lower-cased.
type Marks struct {
	Site   []string // Sec-Fetch-Site
	Mode   []string // Sec-Fetch-Mode
	Dest   []string // Sec-Fetch-Dest
	Origin []string // Origin
}

// Refused says which part of the rule on requests that other pages cause
// refuses a request (SPEC §6, "What protects a link and its session").
type Refused int

const (
	// Allowed: the rule does not refuse the request.
	Allowed Refused = iota
	// OtherOrigin: the browser marks the request as coming from another
	// origin, and it is not a navigation by GET.
	OtherOrigin
	// UpgradeOrigin: an upgrade whose Origin is not the name's own.
	UpgradeOrigin
	// ChangeOrigin: a state-changing request from a client that sends no
	// Sec-Fetch-Site, whose Origin is missing or not the name's own.
	ChangeOrigin
)

// String is a short fixed word for the log.
func (r Refused) String() string {
	switch r {
	case Allowed:
		return "allowed"
	case OtherOrigin:
		return "other-origin"
	case UpgradeOrigin:
		return "upgrade-origin"
	case ChangeOrigin:
		return "change-origin"
	}
	return "unknown"
}

// Judge applies the rule to one request on the link name name. method is
// the request's method as received; upgrade is true if the request asks
// for a protocol upgrade (blue has already refused every upgrade that is
// not a WebSocket's). It is a pure function, and it applies to every path,
// /.portalgun/ included. The three parts are tried in this order, and the
// first that refuses decides:
//
//  1. An upgrade is refused (UpgradeOrigin) unless Origin is the name's
//     own. This holds whatever Sec-Fetch-Site says: one browser puts none
//     on a WebSocket request.
//  2. A request with Sec-Fetch-Site present is refused (OtherOrigin)
//     unless its value is same-origin or none, or the request is a
//     navigation by GET: the method is exactly GET, Sec-Fetch-Mode is
//     navigate, and Sec-Fetch-Dest is document or empty.
//  3. A request with Sec-Fetch-Site absent whose method is anything but
//     GET, HEAD or OPTIONS is refused (ChangeOrigin) unless Origin is the
//     name's own.
//
// "Origin is the name's own" means the header has exactly one line and it
// equals, byte for byte, "https://" followed by the name: null, another
// scheme, a port, a trailing slash, capitals, a second line or no line at
// all are not it. A fetch header "has the value v" only if it has exactly
// one line and that line is v, byte for byte: two lines, an empty line or
// another spelling are present and not v. Methods are compared as
// received: "get" is not GET.
func Judge(name names.Name, method string, upgrade bool, m Marks) Refused {
	ownOrigin := len(m.Origin) == 1 && m.Origin[0] == "https://"+name.String()

	if upgrade && !ownOrigin {
		return UpgradeOrigin
	}

	if m.Site != nil {
		if hasValue(m.Site, "same-origin") || hasValue(m.Site, "none") {
			return Allowed
		}
		navigation := method == "GET" && hasValue(m.Mode, "navigate") &&
			(hasValue(m.Dest, "document") || hasValue(m.Dest, "empty"))
		if navigation {
			return Allowed
		}
		return OtherOrigin
	}

	if method != "GET" && method != "HEAD" && method != "OPTIONS" && !ownOrigin {
		return ChangeOrigin
	}
	return Allowed
}

// hasValue reports whether lines is exactly one line equal to v.
func hasValue(lines []string, v string) bool {
	return len(lines) == 1 && lines[0] == v
}
