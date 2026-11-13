package link

import (
	"slices"
	"strings"

	"github.com/cmdruid/portalgun/internal/names"
)

// WithoutSession returns a request's Cookie header lines without the
// session cookie, for the request blue forwards to the service (SPEC §6:
// the session cookie is removed before the request is forwarded; every
// other cookie passes as it came).
//
// Each line is split at its semicolons, and a cookie's name is what stands
// before its first equals sign once the piece is trimmed of spaces and tabs,
// as SessionCookie reads them. Every piece whose name is exactly CookieName
// is dropped. A line from which nothing is dropped is returned as it came,
// byte for byte. A line from which something is dropped is written again
// from its other pieces, each trimmed of spaces and tabs, in their order,
// joined by "; ", with empty pieces left out; a line so left with nothing is
// dropped. The result is nil if no line is left.
func WithoutSession(cookieLines []string) []string {
	var out []string
	for _, line := range cookieLines {
		if !holdsSession(line) {
			out = append(out, line)
			continue
		}
		var kept []string
		for part := range strings.SplitSeq(line, ";") {
			p := strings.Trim(part, " \t")
			if p == "" || isSessionPair(p) {
				continue
			}
			kept = append(kept, p)
		}
		if len(kept) > 0 {
			out = append(out, strings.Join(kept, "; "))
		}
	}
	return out
}

// holdsSession reports whether one Cookie line has a piece named CookieName.
func holdsSession(line string) bool {
	for part := range strings.SplitSeq(line, ";") {
		if isSessionPair(strings.Trim(part, " \t")) {
			return true
		}
	}
	return false
}

// isSessionPair reports whether a trimmed piece of a Cookie line is the
// session cookie: its name, before its first equals sign, is CookieName.
func isSessionPair(p string) bool {
	name, _, ok := strings.Cut(p, "=")
	return ok && name == CookieName
}

// blueCookiePrefix is the beginning, in lower case, of every cookie name
// that is blue's: a service may set none of them (SPEC §6).
const blueCookiePrefix = "__host-portalgun."

// SetsBlueCookie reports whether one Set-Cookie line of a service's answer
// would set a cookie of blue's, and so must be removed (SPEC §6: blue
// removes from the service's answers any Set-Cookie whose name, trimmed and
// without regard to case, begins __host-portalgun.).
//
// The cookie's pair is what stands before the line's first semicolon. Its
// name is what stands before the pair's first equals sign, trimmed of spaces
// and tabs; the line sets blue's cookie if that name, with ASCII letters put
// in lower case, begins blueCookiePrefix. A pair whose name is empty, either
// because it has no equals sign at all or because it begins with one, is read
// as some browsers read it, as a cookie whose whole text is its value: the
// line sets blue's cookie if that value, trimmed and in lower case, begins
// blueCookiePrefix.
func SetsBlueCookie(line string) bool {
	pair, _, _ := strings.Cut(line, ";")
	name, value, ok := strings.Cut(pair, "=")
	if !ok {
		name, value = "", pair
	}
	name = strings.Trim(name, " \t")
	if name != "" {
		return hasFoldPrefix(name, blueCookiePrefix)
	}
	return hasFoldPrefix(strings.Trim(value, " \t"), blueCookiePrefix)
}

// hasFoldPrefix reports whether s begins with prefix, a lower-case ASCII
// string, once the ASCII letters of s are put in lower case. Other bytes
// must be equal.
func hasFoldPrefix(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != prefix[i] {
			return false
		}
	}
	return true
}

// Names returns every name that has a link or a session in the store, live
// or not, each once, in ascending order of its text. Blue compares them with
// a new grant to end the links of names whose entry changed (SPEC §6, "a
// change to the name ends its links").
func (s *Store) Names() []names.Name {
	seen := map[names.Name]bool{}
	var out []names.Name
	add := func(n names.Name) {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	for _, l := range s.links {
		add(l.Name)
	}
	for _, r := range s.sessions {
		add(r.Name)
	}
	slices.SortFunc(out, func(a, b names.Name) int { return strings.Compare(a.String(), b.String()) })
	return out
}
