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
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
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
	switch k {
	case Grant, Statement:
		return ECDSAP256
	case Report:
		return Ed25519
	}
	return 0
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
	if alg != ECDSAP256 && alg != Ed25519 {
		return PublicKey{}, ErrKey
	}
	raw, ok := decodeOneSpelling(text)
	if !ok {
		return PublicKey{}, ErrKey
	}
	switch alg {
	case ECDSAP256:
		if len(raw) != 65 || raw[0] != 4 {
			return PublicKey{}, ErrKey
		}
		if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw); err != nil {
			return PublicKey{}, ErrKey
		}
	case Ed25519:
		if len(raw) != ed25519.PublicKeySize {
			return PublicKey{}, ErrKey
		}
	}
	return PublicKey{alg: alg, raw: text}, nil
}

// String returns the key as ParsePublicKey reads it. The zero key gives "".
func (k PublicKey) String() string {
	return k.raw
}

// Algorithm returns the key's algorithm, or 0 for the zero key.
func (k PublicKey) Algorithm() Algorithm {
	return k.alg
}

// IsZero reports whether k is the zero value.
func (k PublicKey) IsZero() bool {
	return k == PublicKey{}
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
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ECDSASignerFromPEM returns a Signer for the P-256 private key in pemBytes,
// as GenerateECDSAKey writes it. It refuses, with ErrKey, anything else: a key
// on another curve, another kind of key, more than one block, or bytes after
// the block.
func ECDSASignerFromPEM(pemBytes []byte) (Signer, error) {
	if !bytes.HasPrefix(pemBytes, []byte("-----BEGIN ")) {
		return nil, ErrKey
	}
	block, rest := pem.Decode(pemBytes)
	if block == nil || len(rest) != 0 || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 {
		return nil, ErrKey
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, ErrKey
	}
	priv, ok := k.(*ecdsa.PrivateKey)
	if !ok || priv.Curve != elliptic.P256() {
		return nil, ErrKey
	}
	pubBytes, err := priv.PublicKey.Bytes()
	if err != nil {
		return nil, ErrKey
	}
	pub, err := ParsePublicKey(ECDSAP256, b64.EncodeToString(pubBytes))
	if err != nil {
		return nil, ErrKey
	}
	return &ecdsaSigner{priv: priv, pub: pub}, nil
}

// Ed25519Signer returns a Signer for key. It refuses a key of the wrong
// length with ErrKey.
func Ed25519Signer(key ed25519.PrivateKey) (Signer, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, ErrKey
	}
	pub, err := ParsePublicKey(Ed25519, b64.EncodeToString(key.Public().(ed25519.PublicKey)))
	if err != nil {
		return nil, ErrKey
	}
	return &ed25519Signer{priv: append(ed25519.PrivateKey(nil), key...), pub: pub}, nil
}

// Seal signs payload as an object of the given kind and returns the envelope.
// It refuses a signer whose key is not of the kind's algorithm with
// ErrAlgorithm. Before returning it checks that the envelope it made opens
// with the signer's own public key, so a faulty signer cannot put out an
// envelope that nobody can verify.
func Seal(kind Kind, payload []byte, s Signer) ([]byte, error) {
	prefix, ok := prefixOf(kind)
	if !ok {
		return nil, ErrKind
	}
	if s == nil || s.Public().Algorithm() != kind.Algorithm() {
		return nil, ErrAlgorithm
	}
	sig, err := s.Sign(append([]byte(prefix), payload...))
	if err != nil {
		return nil, err
	}
	env := buildEnvelope(b64.EncodeToString(payload), b64.EncodeToString(sig))
	if _, err := Open(kind, env, s.Public(), len(payload)); err != nil {
		return nil, err
	}
	return env, nil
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
	prefix, ok := prefixOf(kind)
	if !ok {
		return nil, ErrKind
	}
	if key.Algorithm() != kind.Algorithm() {
		return nil, ErrAlgorithm
	}
	if maxPayload < 0 {
		maxPayload = 0
	}
	if len(envelope) > maxEnvelopeLen(maxPayload) {
		return nil, ErrSize
	}
	p, sg, ok := splitEnvelope(envelope)
	if !ok {
		return nil, ErrForm
	}
	payload, ok := decodeOneSpelling(p)
	if !ok {
		return nil, ErrForm
	}
	sig, ok := decodeOneSpelling(sg)
	if !ok || len(sig) != sigLen {
		return nil, ErrForm
	}
	if len(payload) > maxPayload {
		return nil, ErrSize
	}
	msg := append([]byte(prefix), payload...)
	pub, err := b64.DecodeString(key.raw)
	if err != nil {
		return nil, ErrKey
	}
	switch key.alg {
	case ECDSAP256:
		if err := verifyECDSA(pub, msg, sig); err != nil {
			return nil, err
		}
	case Ed25519:
		if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
			return nil, ErrSignature
		}
	}
	return payload, nil
}

const (
	prefixGrant     = "portalgun grant\n"
	prefixStatement = "portalgun statement\n"
	prefixReport    = "portalgun report\n"

	envHead = `{"payload":"`
	envMid  = `","signature":"`
	envTail = `"}`

	sigLen    = 64
	sigTextLn = 86 // base64url length of a 64-byte signature
)

var b64 = base64.RawURLEncoding.Strict()

// EncodeText writes bytes as base64url without padding, the form in which
// keys, hashes, payloads and signatures are written.
func EncodeText(b []byte) string {
	return b64.EncodeToString(b)
}

// DecodeText reads what EncodeText writes, and reports false for text that
// is not in that one spelling: padding, stray bits, a character outside the
// alphabet, or a line break.
func DecodeText(text string) ([]byte, bool) {
	return decodeOneSpelling(text)
}

// decodeOneSpelling decodes base64url text and accepts it only if encoding
// the result gives the same text back. The standard decoder skips carriage
// returns and line feeds wherever they appear, even in strict mode, so a
// decode that succeeds does not show that the text was in its one spelling.
func decodeOneSpelling(text string) ([]byte, bool) {
	raw, err := b64.DecodeString(text)
	if err != nil || b64.EncodeToString(raw) != text {
		return nil, false
	}
	return raw, true
}

func prefixOf(k Kind) (string, bool) {
	switch k {
	case Grant:
		return prefixGrant, true
	case Statement:
		return prefixStatement, true
	case Report:
		return prefixReport, true
	}
	return "", false
}

func buildEnvelope(p, s string) []byte {
	return []byte(envHead + p + envMid + s + envTail)
}

// maxEnvelopeLen is the length of an envelope holding a payload of n bytes.
func maxEnvelopeLen(n int) int {
	const limit = 1 << 40 // far above any real size; keeps the sum from overflowing
	if n > limit {
		n = limit
	}
	enc := n / 3 * 4
	enc += [3]int{0, 2, 3}[n%3]
	return len(envHead) + enc + len(envMid) + sigTextLn + len(envTail)
}

// splitEnvelope extracts the two strings and accepts only if rebuilding the
// envelope from them gives exactly the input.
func splitEnvelope(env []byte) (p, s string, ok bool) {
	if len(env) < len(envHead)+len(envTail) || !bytes.HasPrefix(env, []byte(envHead)) || !bytes.HasSuffix(env, []byte(envTail)) {
		return "", "", false
	}
	rest := env[len(envHead) : len(env)-len(envTail)]
	i := bytes.Index(rest, []byte(envMid))
	if i < 0 {
		return "", "", false
	}
	p, s = string(rest[:i]), string(rest[i+len(envMid):])
	if !bytes.Equal(buildEnvelope(p, s), env) {
		return "", "", false
	}
	return p, s, true
}

func digest(msg []byte) []byte {
	h := sha256.Sum256(msg)
	return h[:]
}

func verifyECDSA(pubBytes, msg, sig []byte) error {
	n := elliptic.P256().Params().N
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	half := new(big.Int).Rsh(n, 1)
	if r.Sign() == 0 || s.Sign() == 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 || s.Cmp(half) > 0 {
		return ErrForm
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pubBytes)
	if err != nil {
		return ErrKey
	}
	if !ecdsa.Verify(pub, digest(msg), r, s) {
		return ErrSignature
	}
	return nil
}

type ecdsaSigner struct {
	priv *ecdsa.PrivateKey
	pub  PublicKey
}

func (e *ecdsaSigner) Public() PublicKey { return e.pub }

func (e *ecdsaSigner) Sign(message []byte) ([]byte, error) {
	der, err := ecdsa.SignASN1(rand.Reader, e.priv, digest(message))
	if err != nil {
		return nil, err
	}
	var rs struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &rs); err != nil || len(rest) != 0 {
		return nil, ErrSignature
	}
	return canonicalECDSA(rs.R, rs.S)
}

// canonicalECDSA writes the ECDSA signature (r, s) in its one canonical form:
// r and s as 32 big-endian bytes each, with s replaced by n − s when it is
// above half the order n (both verify; only the lower one is accepted). It
// refuses, with ErrSignature, numbers that are not in 1..n−1. It does not
// verify the signature.
func canonicalECDSA(r, s *big.Int) ([]byte, error) {
	n := elliptic.P256().Params().N
	if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 {
		return nil, ErrSignature
	}
	if s.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
		s = new(big.Int).Sub(n, s)
	}
	out := make([]byte, sigLen)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out, nil
}

type ed25519Signer struct {
	priv ed25519.PrivateKey
	pub  PublicKey
}

func (e *ed25519Signer) Public() PublicKey { return e.pub }

func (e *ed25519Signer) Sign(message []byte) ([]byte, error) {
	return ed25519.Sign(e.priv, message), nil
}
