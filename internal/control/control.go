// Package control is blue's control socket (SPEC §10 "Blue's control
// socket"): a Unix socket on which a caller sends one request and receives
// one answer. It knows nothing about blue: the service gives it a handler.
//
// Fourteen requests exist (key-new, key-list, key-revoke and key-revoke-all
// are for a name's keys; pending is for the caller's own pending requests):
// names; link-new, which asks for a magic link for one name with the link's
// options; link-list, link-revoke and
// link-revoke-all (SPEC §6, "Making a link"); register and
// register-cancel, which ask for a name for a service the caller runs and
// withdraw that request (SPEC §6, "A name's account"); and map and unmap,
// which serve a random name of the machine's wildcard on a port and stop
// serving it (SPEC §5, §8 "Standing rules"). The socket admits root, the
// service's own account and the members of the service's own group (SPEC §6,
// "Before phase B is built", item 1): its file's mode is the gate. Each
// caller's account number is read from the kernel and handed to the
// handler, which judges each request by its own rule; nothing about
// identity is ever taken from the message.
//
// Whoever connects is assumed hostile. A request is read with a size and a
// time limit and accepted only in its one spelling; nothing a caller sends
// is ever logged or repeated.
package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/cmdruid/portalgun/internal/names"
)

// The limits (SPEC §10, and §9 Proposed for the answer).
const (
	// MaxRequest is the largest request, in bytes.
	MaxRequest = 4096
	// MaxAnswer is the largest answer, in bytes.
	MaxAnswer = 256_000
	// MaxOption is the largest value of a link-new number.
	MaxOption = 2_147_483_647
	// MaxPayload is the longest link-new payload, in bytes.
	MaxPayload = 1024
	// MaxKeyTTL is the longest key-new ttl, in seconds: ten years.
	MaxKeyTTL = 10 * 365 * 24 * 60 * 60
)

// RequestKind says which request a caller made.
type RequestKind int

const (
	// RequestNames asks for the tunnel's state, the grant in force and its
	// names.
	RequestNames RequestKind = iota + 1
	// RequestLinkNew asks for a new magic link for one name.
	RequestLinkNew
	// RequestLinkList asks for a name's links and sessions.
	RequestLinkList
	// RequestLinkRevoke asks to end one link of a name and its sessions.
	RequestLinkRevoke
	// RequestLinkRevokeAll asks to end every link of a name and their
	// sessions.
	RequestLinkRevokeAll
	// RequestRegister asks for a name for a service on a port, in a mode.
	RequestRegister
	// RequestRegisterCancel withdraws a request for a name.
	RequestRegisterCancel
	// RequestMap maps a random name to a port.
	RequestMap
	// RequestUnmap ends a random name's mapping.
	RequestUnmap
	// RequestKeyNew asks for a new key for one name.
	RequestKeyNew
	// RequestKeyList asks for a name's keys.
	RequestKeyList
	// RequestKeyRevoke asks to end one key of a name.
	RequestKeyRevoke
	// RequestKeyRevokeAll asks to end every key of a name.
	RequestKeyRevokeAll
	// RequestPending asks for the caller's own pending requests for names
	// (phase L, L-24).
	RequestPending
)

// The request words.
const (
	namesRequest      = `{"request":"names"}`
	pendingRequest    = `{"request":"pending"}`
	linkNewKind       = "link-new"
	linkListKind      = "link-list"
	linkRevokeKind    = "link-revoke"
	linkRevokeAllKind = "link-revoke-all"
	registerKind      = "register"
	registerCancel    = "register-cancel"
	mapKind           = "map"
	unmapKind         = "unmap"
	keyNewKind        = "key-new"
	keyListKind       = "key-list"
	keyRevokeKind     = "key-revoke"
	keyRevokeAllKind  = "key-revoke-all"
)

// The modes a register request may carry (SPEC §6, "Before phase B is
// built", item 10: one must be given).
const (
	ModeOpen = "open"
	ModeLink = "link"
)

// The other modes a name may be listed in: a listed name's mode is one of
// ModeOpen, ModeLink, ModeKey and ModeLinkKey. A register request still
// carries only ModeOpen or ModeLink.
const (
	ModeKey     = "key"
	ModeLinkKey = "link,key"
)

// NamesRequest returns the names request as a caller sends it.
func NamesRequest() []byte { return []byte(namesRequest) }

// PendingListRequest returns the request for the caller's own pending
// requests as a caller sends it: exactly {"request":"pending"}.
func PendingListRequest() []byte { return []byte(pendingRequest) }

// linkNewRequest is the link-new request's one spelling, in field order.
type linkNewRequest struct {
	Request string `json:"request"`
	Name    string `json:"name"`
	TTL     int64  `json:"ttl"`
	Uses    int64  `json:"uses"`
	Session int64  `json:"session"`
	Idle    int64  `json:"idle"`
	Payload string `json:"payload"`
}

type nameRequest struct {
	Request string `json:"request"`
	Name    string `json:"name"`
}

type revokeRequest struct {
	Request string `json:"request"`
	Name    string `json:"name"`
	ID      string `json:"id"`
}

type registerRequest struct {
	Request string `json:"request"`
	Name    string `json:"name"`
	Port    int64  `json:"port"`
	Mode    string `json:"mode"`
}

type mapRequest struct {
	Request string `json:"request"`
	Name    string `json:"name"`
	Port    int64  `json:"port"`
}

// union holds whatever a caller sent, leniently; the bytes are accepted
// only if the one spelling of what it holds is the bytes themselves.
type union struct {
	Request string `json:"request"`
	Name    string `json:"name"`
	TTL     int64  `json:"ttl"`
	Uses    int64  `json:"uses"`
	Session int64  `json:"session"`
	Idle    int64  `json:"idle"`
	Payload string `json:"payload"`
	ID      string `json:"id"`
	Port    int64  `json:"port"`
	Mode    string `json:"mode"`
}

// marshalRequest writes v with HTML escaping off, so that only '"' and '\'
// are escaped, and no line feed after: a payload of 1024 bytes then fits
// MaxRequest.
func marshalRequest(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		// Structs of strings and numbers always marshal.
		panic("control: request does not marshal")
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// LinkNewRequest returns the link-new request for n as a caller sends it:
// {"request":"link-new","name":"<n>","ttl":T,"uses":U,"session":S,"idle":I,
// "payload":"<p>"}, with n spelled as n.String() gives it; the numbers are
// seconds except uses. The service, not this package, checks the numbers
// against the product's limits. A value that ParseRequest would refuse (a
// number outside 1 to 2147483647, a payload over 1024 bytes or not
// printable ASCII) is written as given and is refused by the service.
func LinkNewRequest(n names.Name, ttl, uses, session, idle int64, payload string) []byte {
	return marshalRequest(linkNewRequest{
		Request: linkNewKind, Name: n.String(),
		TTL: ttl, Uses: uses, Session: session, Idle: idle, Payload: payload,
	})
}

// LinkListRequest returns the link-list request for n.
func LinkListRequest(n names.Name) []byte {
	return marshalRequest(nameRequest{Request: linkListKind, Name: n.String()})
}

// LinkRevokeRequest returns the link-revoke request for the link of n with
// identifier id (32 lower-case hexadecimal digits).
func LinkRevokeRequest(n names.Name, id string) []byte {
	return marshalRequest(revokeRequest{Request: linkRevokeKind, Name: n.String(), ID: id})
}

// LinkRevokeAllRequest returns the link-revoke-all request for n.
func LinkRevokeAllRequest(n names.Name) []byte {
	return marshalRequest(nameRequest{Request: linkRevokeAllKind, Name: n.String()})
}

// RegisterRequest returns the register request for n as a caller sends
// it: {"request":"register","name":"<n>","port":P,"mode":"<mode>"}. The
// service, not this package, judges the port beyond 1 to 65535. A value
// that ParseRequest would refuse is written as given and is refused by the
// service.
func RegisterRequest(n names.Name, port int, mode string) []byte {
	return marshalRequest(registerRequest{Request: registerKind, Name: n.String(), Port: int64(port), Mode: mode})
}

// RegisterCancelRequest returns the register-cancel request for n.
func RegisterCancelRequest(n names.Name) []byte {
	return marshalRequest(nameRequest{Request: registerCancel, Name: n.String()})
}

// MapRequest returns the map request for the random name n as a caller
// sends it: {"request":"map","name":"<n>","port":P}. The service, not this
// package, judges the port beyond 1 to 65535. A value that ParseRequest
// would refuse is written as given and is refused by the service.
func MapRequest(n names.Name, port int) []byte {
	return marshalRequest(mapRequest{Request: mapKind, Name: n.String(), Port: int64(port)})
}

// UnmapRequest returns the unmap request for the random name n.
func UnmapRequest(n names.Name) []byte {
	return marshalRequest(nameRequest{Request: unmapKind, Name: n.String()})
}

type keyNewRequest struct {
	Request string `json:"request"`
	Name    string `json:"name"`
	TTL     int64  `json:"ttl"`
	Payload string `json:"payload"`
}

// KeyNewRequest returns the key-new request for n as a caller sends it:
// {"request":"key-new","name":"<n>","ttl":T,"payload":"<p>"}; ttl is whole
// seconds, 0 for not given. A value that ParseRequest would refuse is
// written as given and is refused by the service.
func KeyNewRequest(n names.Name, ttl int64, payload string) []byte {
	return marshalRequest(keyNewRequest{Request: keyNewKind, Name: n.String(), TTL: ttl, Payload: payload})
}

// KeyListRequest returns the key-list request for n.
func KeyListRequest(n names.Name) []byte {
	return marshalRequest(nameRequest{Request: keyListKind, Name: n.String()})
}

// KeyRevokeRequest returns the key-revoke request for the key of n with
// identifier id (32 lower-case hexadecimal digits).
func KeyRevokeRequest(n names.Name, id string) []byte {
	return marshalRequest(revokeRequest{Request: keyRevokeKind, Name: n.String(), ID: id})
}

// KeyRevokeAllRequest returns the key-revoke-all request for n.
func KeyRevokeAllRequest(n names.Name) []byte {
	return marshalRequest(nameRequest{Request: keyRevokeAllKind, Name: n.String()})
}

// Request is a request that has been accepted.
type Request struct {
	Kind RequestKind
	// Name is the name of every request but names and pending; zero for
	// those.
	Name names.Name
	// TTL, Uses, Session and Idle are a link-new request's options, each
	// from 1 to 2147483647: seconds, except Uses. A key-new request's TTL is
	// from 0 (not given) to MaxKeyTTL. Zero for the other kinds.
	TTL, Uses, Session, Idle int64
	// Payload is a link-new or key-new request's payload: up to 1024 bytes of
	// printable ASCII, possibly empty.
	Payload string
	// ID is a link-revoke or key-revoke request's identifier; empty for the
	// others.
	ID string
	// Port is a register or map request's port, from 1 to 65535; zero for
	// the others.
	Port int
	// Mode is a register request's mode, ModeOpen or ModeLink; empty for
	// the others.
	Mode string
}

// ErrRequest is returned by ParseRequest for anything that is not a
// request in its one accepted spelling.
var ErrRequest = errors.New("control: request not understood")

func optionOK(v int64) bool { return v >= 1 && v <= MaxOption }

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// ParseRequest accepts a request only in its one spelling: exactly the
// bytes {"request":"names"}, or exactly the bytes the constructor of one of
// the other requests writes, where the name is valid and spelled as
// names.Parse gives it back, the link-new numbers are whole numbers from 1
// to 2147483647 and its payload is at most 1024 bytes of printable ASCII,
// a link-revoke identifier is 32 lower-case hexadecimal digits, a
// register request's port is a whole number from 1 to 65535 and its mode
// open or link, a map request's port is a whole number from 1 to
// 65535, a key-new request's ttl is a whole number from 0 to MaxKeyTTL and
// its payload as a link's, and a key-revoke identifier is as a link's. No
// space, no other order, no repeated or extra field, no escape the encoder
// would not write, nothing after. It is a pure function.
func ParseRequest(b []byte) (Request, error) {
	if len(b) > MaxRequest {
		return Request{}, ErrRequest
	}
	if bytes.Equal(b, []byte(namesRequest)) {
		return Request{Kind: RequestNames}, nil
	}
	if bytes.Equal(b, []byte(pendingRequest)) {
		return Request{Kind: RequestPending}, nil
	}
	var u union
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&u); err != nil {
		return Request{}, ErrRequest
	}
	if _, err := dec.Token(); err != io.EOF {
		return Request{}, ErrRequest
	}
	n, err := names.Parse(u.Name)
	if err != nil || n.String() != u.Name {
		return Request{}, ErrRequest
	}
	r := Request{Name: n}
	var want []byte
	switch u.Request {
	case linkNewKind:
		if !optionOK(u.TTL) || !optionOK(u.Uses) || !optionOK(u.Session) || !optionOK(u.Idle) ||
			len(u.Payload) > MaxPayload || !printable(u.Payload) {
			return Request{}, ErrRequest
		}
		r.Kind, r.TTL, r.Uses, r.Session, r.Idle, r.Payload = RequestLinkNew, u.TTL, u.Uses, u.Session, u.Idle, u.Payload
		want = LinkNewRequest(n, u.TTL, u.Uses, u.Session, u.Idle, u.Payload)
	case linkListKind:
		r.Kind = RequestLinkList
		want = LinkListRequest(n)
	case linkRevokeKind:
		if !hexID(u.ID) {
			return Request{}, ErrRequest
		}
		r.Kind, r.ID = RequestLinkRevoke, u.ID
		want = LinkRevokeRequest(n, u.ID)
	case linkRevokeAllKind:
		r.Kind = RequestLinkRevokeAll
		want = LinkRevokeAllRequest(n)
	case registerKind:
		if u.Port < 1 || u.Port > 65535 || (u.Mode != ModeOpen && u.Mode != ModeLink) {
			return Request{}, ErrRequest
		}
		r.Kind, r.Port, r.Mode = RequestRegister, int(u.Port), u.Mode
		want = RegisterRequest(n, int(u.Port), u.Mode)
	case registerCancel:
		r.Kind = RequestRegisterCancel
		want = RegisterCancelRequest(n)
	case mapKind:
		if u.Port < 1 || u.Port > 65535 {
			return Request{}, ErrRequest
		}
		r.Kind, r.Port = RequestMap, int(u.Port)
		want = MapRequest(n, int(u.Port))
	case unmapKind:
		r.Kind = RequestUnmap
		want = UnmapRequest(n)
	case keyNewKind:
		if u.TTL < 0 || u.TTL > MaxKeyTTL || len(u.Payload) > MaxPayload || !printable(u.Payload) {
			return Request{}, ErrRequest
		}
		r.Kind, r.TTL, r.Payload = RequestKeyNew, u.TTL, u.Payload
		want = KeyNewRequest(n, u.TTL, u.Payload)
	case keyListKind:
		r.Kind = RequestKeyList
		want = KeyListRequest(n)
	case keyRevokeKind:
		if !hexID(u.ID) {
			return Request{}, ErrRequest
		}
		r.Kind, r.ID = RequestKeyRevoke, u.ID
		want = KeyRevokeRequest(n, u.ID)
	case keyRevokeAllKind:
		r.Kind = RequestKeyRevokeAll
		want = KeyRevokeAllRequest(n)
	default:
		return Request{}, ErrRequest
	}
	// Strict JSON is not yet one spelling: the same value can be written
	// with another order, a repeated or extra field or an escape. Only the
	// bytes the constructor writes are accepted.
	if !bytes.Equal(want, b) {
		return Request{}, ErrRequest
	}
	return r, nil
}
