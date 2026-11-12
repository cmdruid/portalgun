// Package control is blue's control socket (SPEC §10 "Blue's control
// socket"): a Unix socket on which a caller sends one request and receives
// one answer. It knows nothing about blue: the service gives it a handler.
//
// For now (SPEC §9, Proposed, "`portal-blue names` before phase B") one
// request exists, names, and the socket is open to the service's own
// account only.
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

// namesRequest is the one accepted spelling of the names request.
const namesRequest = `{"request":"names"}`

// NamesRequest returns the names request as a caller sends it.
func NamesRequest() []byte { return []byte(namesRequest) }

// Request is a request that has been accepted.
type Request struct {
	Kind RequestKind
}

// ErrRequest is returned by ParseRequest for anything that is not a
// request in its one accepted spelling.
var ErrRequest = errors.New("control: request not understood")

// ParseRequest accepts exactly the bytes {"request":"names"} and nothing
// else: no space, no other order, no second spelling of a string. It is a
// pure function.
func ParseRequest(b []byte) (Request, error) {
	if len(b) > MaxRequest {
		return Request{}, ErrRequest
	}
	if bytes.Equal(b, []byte(namesRequest)) {
		return Request{Kind: RequestNames}, nil
	}
	return Request{}, ErrRequest
}
