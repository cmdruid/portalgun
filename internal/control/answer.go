package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/names"
)

// socketLabel reports whether s is a socket's name: 1 to 63 bytes of
// lower-case letters, digits and hyphens, not starting or ending with a
// hyphen.
func socketLabel(s string) bool {
	if len(s) < 1 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// ErrAnswer is returned for an answer that is too large, or is not in the
// one spelling Marshal writes, or holds a value Marshal would refuse. It
// holds no part of the answer.
var ErrAnswer = errors.New("control: answer not in the accepted form")

// Tunnel states.
const (
	TunnelUp   = "up"
	TunnelDown = "down"
)

// Certificate states.
const (
	CertificateValid = "valid"
	CertificateNone  = "none"
)

// Names is the answer to the names request.
type Names struct {
	// Tunnel is TunnelUp or TunnelDown.
	Tunnel string `json:"tunnel"`
	// Grant is the grant in force, or nil if there is none.
	Grant *Grant `json:"grant"`
	// Names are the names of the grant in force, strictly ascending. Never
	// nil in a valid answer; written as [] when empty.
	Names []Name `json:"names"`
	// Zone is the zone blue judges a request's name by: a valid name in its
	// one spelling. Optional: left out by an older daemon (phase L, L-27).
	Zone string `json:"zone,omitempty"`
}

// Grant identifies the grant in force. Times are seconds since 1970.
type Grant struct {
	Serial  int64 `json:"serial"`
	Signed  int64 `json:"signed"`
	Expires int64 `json:"expires"`
}

// Name is one name of the grant in force.
type Name struct {
	Name string `json:"name"`
	// Mode is ModeOpen, ModeLink, ModeKey or ModeLinkKey.
	Mode string `json:"mode"`
	// Port is the service's port, 1 to 65535; left out, and 0, when the
	// service is on a socket.
	Port int `json:"port,omitempty"`
	// Socket is the name of the service's socket; left out, and empty, when
	// the service is on a port. At most one of Port and Socket is set: a random
	// name that is not mapped has neither.
	Socket string `json:"socket,omitempty"`
	// Served is true if the service serves this name in this version.
	Served bool `json:"served"`
	// Certificate is CertificateValid or CertificateNone.
	Certificate string `json:"certificate"`
	// Expires is when a valid certificate expires, in seconds since 1970;
	// 0, and left out, for none.
	Expires int64 `json:"expires,omitempty"`
	// Unlisted is true for a name that is not listed to other accounts.
	// Optional: left out when false, and by an older daemon (L-27).
	Unlisted bool `json:"unlisted,omitempty"`
	// Request is the identifier (32 lower-case hexadecimal digits) of the
	// request this portal was granted from, shown only to its owner.
	// Optional: left out when there is none, and by an older daemon.
	Request string `json:"request,omitempty"`
}

// Validate checks n: Tunnel is up or down; a grant has a serial number of
// at least 1 and signing and expiry times with the first before the
// second; Names is not nil and strictly ascending by name; each name is a
// valid name in its one spelling, Mode is open, link, key or link,key,
// at most one of Port (1 to 65535) and Socket (a label of lower-case
// letters, digits and hyphens, at most 63 bytes, not starting or ending
// with a hyphen) is set, a Zone that is present is a valid name in its one
// spelling, and Certificate is valid with an expiry time after 0, or none
// without one.
func (n *Names) Validate() error {
	if n == nil || (n.Tunnel != TunnelUp && n.Tunnel != TunnelDown) || n.Names == nil {
		return ErrAnswer
	}
	if n.Zone != "" {
		z, err := names.Parse(n.Zone)
		if err != nil || z.String() != n.Zone {
			return ErrAnswer
		}
	}
	if g := n.Grant; g != nil {
		if g.Serial < 1 || g.Signed < 0 || g.Expires <= g.Signed {
			return ErrAnswer
		}
	}
	prev := ""
	for i, e := range n.Names {
		p, err := names.Parse(e.Name)
		if err != nil || p.String() != e.Name {
			return ErrAnswer
		}
		if i > 0 && e.Name <= prev {
			return ErrAnswer
		}
		prev = e.Name
		switch e.Mode {
		case ModeOpen, ModeLink, ModeKey, ModeLinkKey:
		default:
			return ErrAnswer
		}
		if e.Port != 0 && e.Socket != "" {
			return ErrAnswer
		}
		if e.Port < 0 || e.Port > 65535 || (e.Socket != "" && !socketLabel(e.Socket)) {
			return ErrAnswer
		}
		if e.Request != "" && !hexID(e.Request) {
			return ErrAnswer
		}
		switch e.Certificate {
		case CertificateValid:
			if e.Expires <= 0 {
				return ErrAnswer
			}
		case CertificateNone:
			if e.Expires != 0 {
				return ErrAnswer
			}
		default:
			return ErrAnswer
		}
	}
	return nil
}

// Marshal validates n and returns it in its one spelling, at most
// MaxAnswer bytes.
func (n *Names) Marshal() ([]byte, error) {
	if err := n.Validate(); err != nil {
		return nil, err
	}
	return marshal(n)
}

// ParseNames reads a names answer, accepting it only if it is at most
// MaxAnswer bytes, valid, and byte for byte what Marshal writes.
func ParseNames(b []byte) (*Names, error) {
	n := new(Names)
	if err := parseStrict(b, n); err != nil {
		return nil, err
	}
	again, err := n.Marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, ErrAnswer
	}
	return n, nil
}

// LinkMade is the answer to the link-new request: the link's identifier,
// the link itself, and when it expires, in seconds since 1970.
type LinkMade struct {
	ID      string `json:"id"`
	Link    string `json:"link"`
	Expires int64  `json:"expires"`
}

// linkQuery is what stands between a link's name and its token.
const linkQuery = link.Path + "?t="

// LinkFor returns the link for name with token, as a link-new answer
// carries it: "https://" + name + "/.portalgun/link?t=" + token.
func LinkFor(name names.Name, token string) string {
	return "https://" + name.String() + linkQuery + token
}

// linkName returns the name a link is for, if the link is exactly
// "https://", a valid name in its one spelling, "/.portalgun/link?t=" and
// 43 characters of the base64url alphabet.
func linkName(s string) (names.Name, bool) {
	rest, ok := strings.CutPrefix(s, "https://")
	if !ok {
		return names.Name{}, false
	}
	host, token, ok := strings.Cut(rest, linkQuery)
	if !ok {
		return names.Name{}, false
	}
	n, err := names.Parse(host)
	if err != nil || n.String() != host {
		return names.Name{}, false
	}
	if _, ok := link.TokenFromQuery("t=" + token); !ok {
		return names.Name{}, false
	}
	return n, true
}

// Validate checks m: the identifier is 32 lower-case hexadecimal digits,
// the link has the one form LinkFor writes, for a valid name, and the
// expiry is after 0.
func (m *LinkMade) Validate() error {
	if m == nil || !link.ID(m.ID).Valid() || m.Expires <= 0 {
		return ErrAnswer
	}
	if _, ok := linkName(m.Link); !ok {
		return ErrAnswer
	}
	return nil
}

// Marshal validates m and returns it in its one spelling.
func (m *LinkMade) Marshal() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return marshal(m)
}

// ParseLinkMade reads the answer to a link-new request for name, accepting
// it only if it is at most MaxAnswer bytes, valid, byte for byte what
// Marshal writes, and its link is for name and no other. The caller treats
// the answer as hostile: a link for another name is refused.
func ParseLinkMade(b []byte, name names.Name) (*LinkMade, error) {
	m := new(LinkMade)
	if err := parseStrict(b, m); err != nil {
		return nil, err
	}
	again, err := m.Marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, ErrAnswer
	}
	if n, ok := linkName(m.Link); !ok || name.IsZero() || n != name {
		return nil, ErrAnswer
	}
	return m, nil
}

// The reasons a request is refused. The list is fixed.
const (
	ReasonNotUnderstood = "request not understood"
	ReasonTooLarge      = "request too large"
	ReasonNotAdmitted   = "caller not admitted"
	ReasonNoAnswer      = "no answer"
	// ReasonTooManyConns: the caller's account already has as many
	// callers served at once as it may.
	ReasonTooManyConns = "too many connections"
	// ReasonNotAllowed: the caller may not do this, for a reason it is not
	// entitled to know (SPEC §6: an account asking about a name it does
	// not own is told only that it may not).
	ReasonNotAllowed = "not allowed"
	// ReasonNotLinkName: the name is not a link name of the grant in
	// force. Told only to root and the service's own account.
	ReasonNotLinkName = "not a link name in force"
	// ReasonNotSaved: what was asked could not be saved, and so did not
	// happen.
	ReasonNotSaved = "could not be saved"
	// ReasonOptionsNotAllowed: the link's options are beyond the product's
	// limits, or beyond what the caller may ask.
	ReasonOptionsNotAllowed = "options not allowed"
	// ReasonTooManyLinks: the name has its most links or sessions.
	ReasonTooManyLinks = "too many links"
	// ReasonNoSuchLink: the name has no link of that identifier.
	ReasonNoSuchLink = "no such link"
	// ReasonPortNotYours: the socket that takes connections to
	// 127.0.0.1 on the port is not the caller's.
	ReasonPortNotYours = "port not yours"
	// ReasonPortNotAllowed: the port is a privileged one.
	ReasonPortNotAllowed = "port not allowed"
	// ReasonNameNotAllowed: the name is not valid for this machine, is
	// reserved, or is already served.
	ReasonNameNotAllowed = "name not allowed"
	// ReasonNameAskedFor: the name already has a pending request.
	ReasonNameAskedFor = "name already asked for"
	// ReasonTooManyRequests: the caller, or the machine, has as many pending
	// requests as it may.
	ReasonTooManyRequests = "too many requests"
	// ReasonNoSuchRequest: the caller has no pending request for that
	// name. Said alike whether there is none or it is another account's.
	ReasonNoSuchRequest = "no such request"
	// ReasonNotRandomName: the name is not a random name of the grant in
	// force. Told only to the wildcard's account, root and the service's
	// own account.
	ReasonNotRandomName = "not a random name of this portal"
	// ReasonPortOutsideBlock: the port is not in the random names' block.
	ReasonPortOutsideBlock = "port outside the block"
	// ReasonPortOtherName: another entry of the grant leads to the port.
	ReasonPortOtherName = "port leads to another name"
	// ReasonNoSuchKey: the name has no key of that identifier.
	ReasonNoSuchKey = "no such key"
	// ReasonTooManyKeys: the name has its most keys.
	ReasonTooManyKeys = "too many keys"
	// ReasonUnlistedPublic: an unlisted portal may not have public access.
	ReasonUnlistedPublic = "unlisted public"
	// ReasonRouteNotAllowed: the route is missing, is given without key
	// access, or is not valid.
	ReasonRouteNotAllowed = "route not allowed"
	// ReasonNoWildcard: an unlisted portal was asked for and the grant in
	// force has no wildcard.
	ReasonNoWildcard = "no wildcard"
	// ReasonSocketNotAllowed: the socket's name is not valid.
	ReasonSocketNotAllowed = "socket not allowed"
	// ReasonSocketNotYours: the socket is not the caller's, or nothing of
	// the caller's accepts connections on it.
	ReasonSocketNotYours = "socket not yours"
	// ReasonSocketNotNamed: the socket's name is not the caller's account
	// name, or that name and a hyphen and more.
	ReasonSocketNotNamed = "socket not named after your account"
)

// Refusal is the answer to a request that is refused.
type Refusal struct {
	Refused string `json:"refused"`
}

func validReason(s string) bool {
	switch s {
	case ReasonNotUnderstood, ReasonTooLarge, ReasonNotAdmitted, ReasonNoAnswer,
		ReasonTooManyConns, ReasonNotAllowed, ReasonNotLinkName, ReasonNotSaved,
		ReasonOptionsNotAllowed, ReasonTooManyLinks, ReasonNoSuchLink,
		ReasonPortNotYours, ReasonPortNotAllowed, ReasonNameNotAllowed,
		ReasonNameAskedFor, ReasonTooManyRequests, ReasonNoSuchRequest,
		ReasonNotRandomName, ReasonPortOutsideBlock, ReasonPortOtherName,
		ReasonNoSuchKey, ReasonTooManyKeys, ReasonUnlistedPublic,
		ReasonRouteNotAllowed, ReasonNoWildcard, ReasonSocketNotAllowed,
		ReasonSocketNotYours, ReasonSocketNotNamed:
		return true
	}
	return false
}

func hexID(s string) bool { return link.ID(s).Valid() }

// The most a link-list answer holds (SPEC §6: a name has at most 256 live
// links and 1024 live sessions), and the most uses a link has.
const (
	MaxListLinks    = 256
	MaxListSessions = 1024
	maxUsesLeft     = 10
)

// LinkInfo is one link in a link-list answer. It has no payload: 256 of
// them would not fit an answer. Times are seconds since 1970.
type LinkInfo struct {
	ID       string `json:"id"`
	Made     int64  `json:"made"`
	Expires  int64  `json:"expires"`
	UsesLeft int    `json:"uses_left"`
	// Session and Idle are the lifetime and idle timeout, in seconds, of
	// the sessions the link makes.
	Session int64 `json:"session"`
	Idle    int64 `json:"idle"`
}

// SessionInfo is one session in a link-list answer; Link is the
// identifier of the link that made it.
type SessionInfo struct {
	ID      string `json:"id"`
	Link    string `json:"link"`
	Made    int64  `json:"made"`
	Expires int64  `json:"expires"`
	Last    int64  `json:"last"`
}

// LinkList is the answer to the link-list request.
type LinkList struct {
	// Links and Sessions are never nil in a valid answer; written as []
	// when empty.
	Links    []LinkInfo    `json:"links"`
	Sessions []SessionInfo `json:"sessions"`
}

// Validate checks l: both arrays are present, each strictly ascending by
// id (so no id twice), at most 256 links and 1024 sessions, every
// identifier 32 lower-case hexadecimal digits, times at least 1, uses_left
// from 1 to 10, and session and idle at least 1.
func (l *LinkList) Validate() error {
	if l == nil || l.Links == nil || l.Sessions == nil ||
		len(l.Links) > MaxListLinks || len(l.Sessions) > MaxListSessions {
		return ErrAnswer
	}
	for i, e := range l.Links {
		if !hexID(e.ID) || (i > 0 && e.ID <= l.Links[i-1].ID) ||
			e.Made < 1 || e.Expires < 1 || e.UsesLeft < 1 || e.UsesLeft > maxUsesLeft ||
			e.Session < 1 || e.Idle < 1 {
			return ErrAnswer
		}
	}
	for i, e := range l.Sessions {
		if !hexID(e.ID) || !hexID(e.Link) || (i > 0 && e.ID <= l.Sessions[i-1].ID) ||
			e.Made < 1 || e.Expires < 1 || e.Last < 1 {
			return ErrAnswer
		}
	}
	return nil
}

// Marshal validates l and returns it in its one spelling.
func (l *LinkList) Marshal() ([]byte, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	return marshal(l)
}

// ParseLinkList reads a link-list answer, accepting it only if it is at
// most MaxAnswer bytes, valid, and byte for byte what Marshal writes.
func ParseLinkList(b []byte) (*LinkList, error) {
	l := new(LinkList)
	if err := parseStrict(b, l); err != nil {
		return nil, err
	}
	again, err := l.Marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, ErrAnswer
	}
	return l, nil
}

// LinkRevoked is the answer to link-revoke and link-revoke-all.
type LinkRevoked struct {
	// Revoked is always true: a refusal is a different answer.
	Revoked bool `json:"revoked"`
	// Sessions is how many sessions ended, 0 to 1024.
	Sessions int `json:"sessions"`
	// Saved says whether the service could save the change.
	Saved bool `json:"saved"`
}

// Validate checks r: revoked is true and sessions is from 0 to 1024.
func (r *LinkRevoked) Validate() error {
	if r == nil || !r.Revoked || r.Sessions < 0 || r.Sessions > MaxListSessions {
		return ErrAnswer
	}
	return nil
}

// Marshal validates r and returns it in its one spelling.
func (r *LinkRevoked) Marshal() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return marshal(r)
}

// ParseLinkRevoked reads a revocation answer, as ParseLinkList reads a
// list.
func ParseLinkRevoked(b []byte) (*LinkRevoked, error) {
	r := new(LinkRevoked)
	if err := parseStrict(b, r); err != nil {
		return nil, err
	}
	again, err := r.Marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, ErrAnswer
	}
	return r, nil
}

// Registered is the answer to the register request: the request's
// identifier.
type Registered struct {
	Registered string `json:"registered"`
}

// Validate checks r: the identifier is 32 lower-case hexadecimal digits.
func (r *Registered) Validate() error {
	if r == nil || !hexID(r.Registered) {
		return ErrAnswer
	}
	return nil
}

// Marshal validates r and returns it in its one spelling.
func (r *Registered) Marshal() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return marshal(r)
}

// ParseRegistered reads a register answer, accepting it only if it is at
// most MaxAnswer bytes, valid, and byte for byte what Marshal writes.
func ParseRegistered(b []byte) (*Registered, error) {
	r := new(Registered)
	if err := parseStrict(b, r); err != nil {
		return nil, err
	}
	again, err := r.Marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, ErrAnswer
	}
	return r, nil
}

// Cancelled is the answer to the register-cancel request.
type Cancelled struct {
	// Cancelled is always true: a refusal is a different answer.
	Cancelled bool `json:"cancelled"`
}

// Validate checks c: cancelled is true.
func (c *Cancelled) Validate() error {
	if c == nil || !c.Cancelled {
		return ErrAnswer
	}
	return nil
}

// Marshal validates c and returns it in its one spelling.
func (c *Cancelled) Marshal() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return marshal(c)
}

// ParseCancelled reads a register-cancel answer, as ParseRegistered reads
// a register answer.
func ParseCancelled(b []byte) (*Cancelled, error) {
	c := new(Cancelled)
	if err := parseStrict(b, c); err != nil {
		return nil, err
	}
	again, err := c.Marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, ErrAnswer
	}
	return c, nil
}

// Mapped is the answer to the map request.
type Mapped struct {
	// Mapped is always true: a refusal is a different answer.
	Mapped bool `json:"mapped"`
}

// Validate checks m: mapped is true.
func (m *Mapped) Validate() error {
	if m == nil || !m.Mapped {
		return ErrAnswer
	}
	return nil
}

// Marshal validates m and returns it in its one spelling.
func (m *Mapped) Marshal() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return marshal(m)
}

// ParseMapped reads a map answer, accepting it only if it is at most
// MaxAnswer bytes, valid, and byte for byte what Marshal writes.
func ParseMapped(b []byte) (*Mapped, error) {
	m := new(Mapped)
	if err := parseStrict(b, m); err != nil {
		return nil, err
	}
	again, err := m.Marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, ErrAnswer
	}
	return m, nil
}

// Unmapped is the answer to the unmap request.
type Unmapped struct {
	// Unmapped is always true: a refusal is a different answer.
	Unmapped bool `json:"unmapped"`
}

// Validate checks u: unmapped is true.
func (u *Unmapped) Validate() error {
	if u == nil || !u.Unmapped {
		return ErrAnswer
	}
	return nil
}

// Marshal validates u and returns it in its one spelling.
func (u *Unmapped) Marshal() ([]byte, error) {
	if err := u.Validate(); err != nil {
		return nil, err
	}
	return marshal(u)
}

// ParseUnmapped reads an unmap answer, as ParseMapped reads a map answer.
func ParseUnmapped(b []byte) (*Unmapped, error) {
	u := new(Unmapped)
	if err := parseStrict(b, u); err != nil {
		return nil, err
	}
	again, err := u.Marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, ErrAnswer
	}
	return u, nil
}

// MaxListKeys is the most a key-list answer holds: a name has at most 64
// live keys.
const MaxListKeys = 64

// KeyMade is the answer to the key-new request: the key's identifier, the
// key itself (43 characters of the base64url alphabet, sent this once), and
// when it expires, in seconds since 1970, 0 for until revoked.
type KeyMade struct {
	ID      string `json:"id"`
	Key     string `json:"key"`
	Expires int64  `json:"expires"`
	// Path is the path of the name's route, which follows the key in the
	// address (L-25). Optional: left out by an older daemon; when present
	// it is a grant.PlainPath.
	Path string `json:"path,omitempty"`
}

func keyOK(s string) bool {
	_, ok := link.TokenFromQuery("t=" + s)
	return ok
}

// Validate checks m: the identifier is 32 lower-case hexadecimal digits,
// the key is 43 characters of the base64url alphabet, the expiry is not
// negative, and a path, if present, is a grant.PlainPath.
func (m *KeyMade) Validate() error {
	if m == nil || !hexID(m.ID) || !keyOK(m.Key) || m.Expires < 0 {
		return ErrAnswer
	}
	if m.Path != "" && !grant.PlainPath(m.Path) {
		return ErrAnswer
	}
	return nil
}

// Marshal validates m and returns it in its one spelling.
func (m *KeyMade) Marshal() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return marshal(m)
}

// ParseKeyMade reads the answer to a key-new request, accepting it only if
// it is at most MaxAnswer bytes, valid, and byte for byte what Marshal
// writes.
func ParseKeyMade(b []byte) (*KeyMade, error) {
	m := new(KeyMade)
	if err := parseStrict(b, m); err != nil {
		return nil, err
	}
	again, err := m.Marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, ErrAnswer
	}
	return m, nil
}

// KeyInfo is one key in a key-list answer. It never holds the key. Times
// are seconds since 1970; Expires is 0 for until revoked.
type KeyInfo struct {
	ID      string `json:"id"`
	Made    int64  `json:"made"`
	Expires int64  `json:"expires"`
	Payload string `json:"payload"`
}

// KeyList is the answer to the key-list request.
type KeyList struct {
	// Keys is never nil in a valid answer; written as [] when empty.
	Keys []KeyInfo `json:"keys"`
}

// Validate checks l: the array is present, strictly ascending by id, at
// most 64 keys, every identifier 32 lower-case hexadecimal digits, made at
// least 1, expires not negative, and each payload at most 1024 bytes of
// printable ASCII.
func (l *KeyList) Validate() error {
	if l == nil || l.Keys == nil || len(l.Keys) > MaxListKeys {
		return ErrAnswer
	}
	for i, e := range l.Keys {
		if !hexID(e.ID) || (i > 0 && e.ID <= l.Keys[i-1].ID) ||
			e.Made < 1 || e.Expires < 0 || len(e.Payload) > MaxPayload || !printable(e.Payload) {
			return ErrAnswer
		}
	}
	return nil
}

// Marshal validates l and returns it in its one spelling.
func (l *KeyList) Marshal() ([]byte, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	return marshal(l)
}

// ParseKeyList reads a key-list answer, as ParseLinkList reads a link-list
// answer.
func ParseKeyList(b []byte) (*KeyList, error) {
	l := new(KeyList)
	if err := parseStrict(b, l); err != nil {
		return nil, err
	}
	again, err := l.Marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, ErrAnswer
	}
	return l, nil
}

// KeysRevoked is the answer to key-revoke and key-revoke-all.
type KeysRevoked struct {
	// Revoked is how many keys ended, 0 to 64.
	Revoked int `json:"revoked"`
	// Saved says whether the service could save the change.
	Saved bool `json:"saved"`
}

// Validate checks r: revoked is from 0 to 64.
func (r *KeysRevoked) Validate() error {
	if r == nil || r.Revoked < 0 || r.Revoked > MaxListKeys {
		return ErrAnswer
	}
	return nil
}

// Marshal validates r and returns it in its one spelling.
func (r *KeysRevoked) Marshal() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return marshal(r)
}

// ParseKeysRevoked reads a key revocation answer, as ParseLinkRevoked reads
// a link's.
func ParseKeysRevoked(b []byte) (*KeysRevoked, error) {
	r := new(KeysRevoked)
	if err := parseStrict(b, r); err != nil {
		return nil, err
	}
	again, err := r.Marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, ErrAnswer
	}
	return r, nil
}

// Marshal returns r in its one spelling.
func (r *Refusal) Marshal() ([]byte, error) {
	if r == nil || !validReason(r.Refused) {
		return nil, ErrAnswer
	}
	return marshal(r)
}

// ParseRefusal reads a refusal, as ParseNames reads a names answer.
func ParseRefusal(b []byte) (*Refusal, error) {
	r := new(Refusal)
	if err := parseStrict(b, r); err != nil {
		return nil, err
	}
	again, err := r.Marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, ErrAnswer
	}
	return r, nil
}

// refusalBytes is the answer for a fixed reason.
func refusalBytes(reason string) []byte {
	b, err := (&Refusal{Refused: reason}).Marshal()
	if err != nil {
		// Only a reason outside the fixed list fails, which this package
		// never passes.
		panic("control: refusal reason not in the list")
	}
	return b
}

func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, ErrAnswer
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(out) > MaxAnswer {
		return nil, ErrAnswer
	}
	return out, nil
}

func parseStrict(b []byte, v any) error {
	if len(b) > MaxAnswer {
		return ErrAnswer
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return ErrAnswer
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrAnswer
	}
	return nil
}

// MaxPending is the most requests a pending answer holds: blue holds at
// most sixteen in all.
const MaxPending = 16

// PendingInfo is one of the caller's pending requests in a pending answer.
// Expires is when it lapses, in seconds since 1970.
type PendingInfo struct {
	// Name is the name asked for; empty for an unlisted portal (always
	// written).
	Name string `json:"name"`
	// ID is the request's identifier, 32 lower-case hexadecimal digits.
	// Optional: left out by an older daemon; required for an unlisted
	// portal.
	ID string `json:"id,omitempty"`
	// Port is the service's port, 1 to 65535; left out, and 0, when the
	// service is on a socket.
	Port int `json:"port,omitempty"`
	// Socket is the service's socket name; left out when it is on a port.
	// Exactly one of Port and Socket is set.
	Socket string `json:"socket,omitempty"`
	// Mode is ModeOpen, ModeLink, ModeKey or ModeLinkKey.
	Mode string `json:"mode"`
	// Route is the route of a mode with key access; left out otherwise.
	Route   *grant.Route `json:"route,omitempty"`
	Expires int64        `json:"expires"`
}

// Pending is the answer to the pending request: the caller's own pending
// requests, or all of them for root and blue's own account (L-24).
type Pending struct {
	// Requests are strictly ascending by (name, id); never nil in a valid
	// answer, written as [] when empty; at most MaxPending.
	Requests []PendingInfo `json:"requests"`
}

// Validate checks p: Requests is not nil and has at most MaxPending
// entries, strictly ascending by (name, id) (an older daemon's answer,
// ascending by name with no ids, is so); each name is empty or valid in its
// one spelling, an id is empty or 32 lower-case hexadecimal digits, a name
// that is empty comes with an id and a mode that is not open, exactly one
// of port (1 to 65535) and socket (grant.ValidSocketName) is set, each mode
// is one of the four, a route is present exactly when the mode has key
// access and passes grant.CheckRoute, and each lapse time is after 0.
func (p *Pending) Validate() error {
	if p == nil || p.Requests == nil || len(p.Requests) > MaxPending {
		return ErrAnswer
	}
	for i, q := range p.Requests {
		if q.Name != "" {
			n, err := names.Parse(q.Name)
			if err != nil || n.String() != q.Name {
				return ErrAnswer
			}
		}
		if q.ID != "" && !hexID(q.ID) {
			return ErrAnswer
		}
		if i > 0 {
			b := p.Requests[i-1]
			if q.Name < b.Name || (q.Name == b.Name && q.ID <= b.ID) {
				return ErrAnswer
			}
		}
		m := grant.Mode(q.Mode)
		if !m.Known() || q.Expires <= 0 || (q.Name == "" && (q.ID == "" || m == grant.ModeOpen)) {
			return ErrAnswer
		}
		if (q.Port != 0) == (q.Socket != "") ||
			(q.Port != 0 && (q.Port < 1 || q.Port > 65535)) ||
			(q.Socket != "" && !grant.ValidSocketName(q.Socket)) {
			return ErrAnswer
		}
		if grant.CheckRoute(m, q.Route) != nil {
			return ErrAnswer
		}
	}
	return nil
}

// Marshal validates p and returns it in its one spelling.
func (p *Pending) Marshal() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return marshal(p)
}

// ParsePending reads a pending answer, accepting it only if it is at most
// MaxAnswer bytes, valid, and byte for byte what Marshal writes.
func ParsePending(b []byte) (*Pending, error) {
	p := new(Pending)
	if err := parseStrict(b, p); err != nil {
		return nil, err
	}
	again, err := p.Marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, ErrAnswer
	}
	return p, nil
}
