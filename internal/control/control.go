// Package control is blue's control socket (SPEC §10 "Blue's control
// socket"): a Unix socket on which a caller sends one request and receives
// one answer. It knows nothing about blue: the service gives it a handler.
//
// Two requests exist: names, and link-new, which asks for a magic link for
// one name (SPEC §6, "Making a link"). The socket admits root, the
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
)

// RequestKind says which request a caller made.
type RequestKind int

const (
	// RequestNames asks for the tunnel's state, the grant in force and its
	// names.
	RequestNames RequestKind = iota + 1
	// RequestLinkNew asks for a new magic link for one name.
	RequestLinkNew
)

// namesRequest is the one accepted spelling of the names request.
const namesRequest = `{"request":"names"}`

// linkNewKind is the request word of link-new.
const linkNewKind = "link-new"

// NamesRequest returns the names request as a caller sends it.
func NamesRequest() []byte { return []byte(namesRequest) }

// linkNewRequest is the link-new request's one spelling, in field order.
type linkNewRequest struct {
	Request string `json:"request"`
	Name    string `json:"name"`
}

// LinkNewRequest returns the link-new request for n as a caller sends it:
// {"request":"link-new","name":"<n>"}, with n spelled as n.String() gives
// it.
func LinkNewRequest(n names.Name) []byte {
	b, err := json.Marshal(linkNewRequest{Request: linkNewKind, Name: n.String()})
	if err != nil {
		// A struct of two strings always marshals.
		panic("control: link-new request does not marshal")
	}
	return b
}

// Request is a request that has been accepted.
type Request struct {
	Kind RequestKind
	// Name is the name a link-new request is for; zero for names.
	Name names.Name
}

// ErrRequest is returned by ParseRequest for anything that is not a
// request in its one accepted spelling.
var ErrRequest = errors.New("control: request not understood")

// ParseRequest accepts a request only in its one spelling: exactly the
// bytes {"request":"names"}, or exactly {"request":"link-new","name":"<n>"}
// where n is a valid name spelled as names.Parse gives it back. No space,
// no other order, no repeated field, no escape, nothing after. It is a pure
// function.
func ParseRequest(b []byte) (Request, error) {
	if len(b) > MaxRequest {
		return Request{}, ErrRequest
	}
	if bytes.Equal(b, []byte(namesRequest)) {
		return Request{Kind: RequestNames}, nil
	}
	var r linkNewRequest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Request{}, ErrRequest
	}
	if _, err := dec.Token(); err != io.EOF {
		return Request{}, ErrRequest
	}
	if r.Request != linkNewKind {
		return Request{}, ErrRequest
	}
	n, err := names.Parse(r.Name)
	if err != nil || n.String() != r.Name {
		return Request{}, ErrRequest
	}
	// Strict JSON is not yet one spelling: the same value can be written
	// with another order, a repeated field or an escape. Only the bytes
	// LinkNewRequest writes are accepted.
	if !bytes.Equal(LinkNewRequest(n), b) {
		return Request{}, ErrRequest
	}
	return Request{Kind: RequestLinkNew, Name: n}, nil
}
