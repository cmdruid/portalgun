// Package control is blue's control socket (SPEC §10 "Blue's control
// socket"): a Unix socket on which a caller sends one request and receives
// one answer. It knows nothing about blue: the service gives it a handler.
//
// One request exists: names, which asks for the tunnel's state, the grant in
// force and its names. Keys and links are made by the admin and listed in
// the grant (SPEC §6, "Proposed for phase N"), not asked of blue. The socket
// admits root, the service's own account and the members of the service's
// own group (SPEC §6, "Before phase B is built", item 1): its file's mode is
// the gate. Each caller's account number is read from the kernel and handed
// to the handler, which judges each request by its own rule; nothing about
// identity is ever taken from the message.
//
// Whoever connects is assumed hostile. A request is read with a size and a
// time limit and accepted only in its one spelling; nothing a caller sends
// is ever logged or repeated.
package control

import (
	"bytes"
	"errors"
)

// The limits (SPEC §10, and §9 Proposed for the answer).
const (
	// MaxRequest is the largest request, in bytes.
	MaxRequest = 4096
	// MaxAnswer is the largest answer, in bytes.
	MaxAnswer = 256_000
)

// RequestKind says which request a caller made.
type RequestKind int

const (
	// RequestNames asks for the tunnel's state, the grant in force and its
	// names.
	RequestNames RequestKind = iota + 1
)

// namesRequest is the names request's one spelling.
const namesRequest = `{"request":"names"}`

// The modes a listed name may be in.
const (
	ModeOpen    = "open"
	ModeLink    = "link"
	ModeKey     = "key"
	ModeLinkKey = "link,key"
)

// NamesRequest returns the names request as a caller sends it.
func NamesRequest() []byte { return []byte(namesRequest) }

// Request is a request that has been accepted.
type Request struct {
	Kind RequestKind
}

// ErrRequest is returned by ParseRequest for anything that is not a
// request in its one accepted spelling.
var ErrRequest = errors.New("control: request not understood")

// ParseRequest accepts a request only in its one spelling: exactly the
// bytes {"request":"names"}. No space, no other order, no repeated or extra
// field, no escape, nothing after. It is a pure function.
func ParseRequest(b []byte) (Request, error) {
	if !bytes.Equal(b, []byte(namesRequest)) {
		return Request{}, ErrRequest
	}
	return Request{Kind: RequestNames}, nil
}
