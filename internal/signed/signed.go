// Package signed puts a payload in a signed envelope and takes it out again
// (SPEC §10).
//
// An envelope holds the exact payload bytes and a signature over a fixed
// prefix followed by those bytes. The prefix depends on the kind of object,
// so a grant can never be accepted as a statement or a report. The signature
// algorithm also depends on the kind and on nothing inside the envelope: what
// the admin signs (grants and statements) is ECDSA on P-256 with SHA-256; a
// blue portal's report is Ed25519.
//
// Everything has one spelling. An envelope is exactly
//
//	{"payload":"<base64url>","signature":"<base64url>"}
//
// with no other bytes, base64url without padding and with no stray bits, and
// a signature in canonical form. Open refuses anything else, so two different
// byte strings never mean the same signed object.
//
// Open's input comes from another machine and may be hostile. No error from
// this package contains any part of its input.
package signed

import (
	"crypto/ed25519"
	"errors"
)

// Kind says what a payload is. It selects the prefix and the algorithm.
type Kind int

// The kinds of signed object.
const (
	Grant     Kind = iota + 1 // signed by the admin
	Statement                 // the tunnel statement, signed by the admin
	Report                    // signed by a blue portal
)

// Algorithm is a signature algorithm.
type Algorithm int

// The algorithms in use.
const (
	ECDSAP256 Algorithm = iota + 1 // ECDSA on P-256 with SHA-256
	Ed25519
)

// Algorithm returns the algorithm that signs objects of kind k: ECDSAP256 for
// Grant and Statement, Ed25519 for Report. It returns 0 for an unknown kind.
func (k Kind) Algorithm() Algorithm {
	panic("not implemented")
}

// The reasons an envelope or a key is refused. Each refusal is exactly one of
// these values, so callers compare with errors.Is. Their texts are fixed.
var (
	ErrKind      = errors.New("signed: unknown kind of object")
	ErrAlgorithm = errors.New("signed: key is not of the algorithm this kind of object is signed with")
	ErrSize      = errors.New("signed: larger than the limit given")
	ErrForm      = errors.New("signed: not in the one accepted form")
	ErrSignature = errors.New("signed: signature does not verify")
	ErrKey       = errors.New("signed: not a valid key")
)

// PublicKey is a public key in its one accepted form. PublicKey values are
// comparable with ==, and the zero value is no key.
type PublicKey struct {
	alg Algorithm
	raw string
}

// ParsePublicKey reads a public key written as base64url without padding.
// For ECDSAP256 the bytes are the 65-byte uncompressed point (0x04, X, Y),
// which must be on the curve; a compressed point is refused. For Ed25519 they
// are the 32-byte key. Anything else, including padding or stray bits in the
// base64url, is refused with ErrKey.
func ParsePublicKey(alg Algorithm, text string) (PublicKey, error) {
	panic("not implemented")
}

// String returns the key as ParsePublicKey reads it. The zero key gives "".
func (k PublicKey) String() string {
	panic("not implemented")
}

// Algorithm returns the key's algorithm, or 0 for the zero key.
func (k PublicKey) Algorithm() Algorithm {
	panic("not implemented")
}

// IsZero reports whether k is the zero value.
func (k PublicKey) IsZero() bool {
	panic("not implemented")
}

// Signer signs with one private key. The admin's signer is a key in a file
// in tests and on a machine without a TPM, and a key held by the TPM
// otherwise; a blue portal's is its portal key.
type Signer interface {
	// Public returns the key that verifies this signer's signatures.
	Public() PublicKey
	// Sign returns the signature over message, in canonical form. For
	// ECDSAP256 that is 64 bytes: the two numbers of the signature, each as
	// 32 big-endian bytes, the second not above half the order of the curve.
	// For Ed25519 it is the 64-byte signature.
	Sign(message []byte) ([]byte, error)
}

// GenerateECDSAKey makes a new P-256 private key and returns it as a PEM
// block of type "PRIVATE KEY" (PKCS #8), for a signer kept in a file.
func GenerateECDSAKey() ([]byte, error) {
	panic("not implemented")
}

// ECDSASignerFromPEM returns a Signer for the P-256 private key in pemBytes,
// as GenerateECDSAKey writes it. It refuses, with ErrKey, anything else: a key
// on another curve, another kind of key, more than one block, or bytes after
// the block.
func ECDSASignerFromPEM(pemBytes []byte) (Signer, error) {
	panic("not implemented")
}

// Ed25519Signer returns a Signer for key. It refuses a key of the wrong
// length with ErrKey.
func Ed25519Signer(key ed25519.PrivateKey) (Signer, error) {
	panic("not implemented")
}

// Seal signs payload as an object of the given kind and returns the envelope.
// It refuses a signer whose key is not of the kind's algorithm with
// ErrAlgorithm. Before returning it checks that the envelope it made opens
// with the signer's own public key, so a faulty signer cannot put out an
// envelope that nobody can verify.
func Seal(kind Kind, payload []byte, s Signer) ([]byte, error) {
	panic("not implemented")
}

// Open checks envelope as an object of the given kind signed by key, and
// returns the payload. The checks, in order:
//
//   - kind is known (ErrKind) and key is of the kind's algorithm
//     (ErrAlgorithm);
//   - the envelope cannot hold a payload longer than maxPayload bytes, judged
//     from its length before anything is decoded (ErrSize);
//   - the envelope is in the one accepted form described in the package
//     comment, and the signature is in canonical form (ErrForm);
//   - the payload is at most maxPayload bytes (ErrSize);
//   - the signature verifies over the kind's prefix followed by the payload
//     (ErrSignature).
//
// The returned slice is a copy. Open never panics and never returns a payload
// with an error.
func Open(kind Kind, envelope []byte, key PublicKey, maxPayload int) ([]byte, error) {
	panic("not implemented")
}
