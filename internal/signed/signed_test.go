package signed

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
)

var allErrs = []error{ErrKind, ErrAlgorithm, ErrSize, ErrForm, ErrSignature, ErrKey}

func isPkgErr(err error) bool {
	for _, e := range allErrs {
		if err == e {
			return true
		}
	}
	return false
}

// checkHostile asserts err is one of the package's values and does not echo in.
func checkHostile(t *testing.T, err error, in []byte) {
	t.Helper()
	if err == nil {
		return
	}
	if !isPkgErr(err) {
		t.Errorf("error %v is not one of the package's values", err)
	}
	if len(in) >= 8 && strings.Contains(err.Error(), string(in)) {
		t.Errorf("error contains the input")
	}
}

type keys struct {
	ecdsa  Signer
	ecdsa2 Signer
	ed     Signer
	ed2    Signer
}

func (k keys) signerFor(kind Kind) Signer {
	if kind.Algorithm() == Ed25519 {
		return k.ed
	}
	return k.ecdsa
}

func newECDSASigner(t testing.TB) Signer {
	t.Helper()
	p, err := GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := ECDSASignerFromPEM(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newEdSigner(t testing.TB) Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Ed25519Signer(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newKeys(t testing.TB) keys {
	return keys{newECDSASigner(t), newECDSASigner(t), newEdSigner(t), newEdSigner(t)}
}

var kinds = []Kind{Grant, Statement, Report}

const maxP = 1000

func TestRoundTrip(t *testing.T) {
	ks := newKeys(t)
	for _, kind := range kinds {
		s := ks.signerFor(kind)
		// Proves SPEC §10: an envelope opens to exactly the payload sealed, empty or at the limit.
		for _, n := range []int{0, 1, 2, 3, 100, maxP} {
			payload := bytes.Repeat([]byte{0xA5}, n)
			env, err := Seal(kind, payload, s)
			if err != nil {
				t.Fatalf("kind %d n %d: %v", kind, n, err)
			}
			got, err := Open(kind, env, s.Public(), maxP)
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("kind %d n %d: got %v, %v", kind, n, got, err)
			}
			// Proves SPEC §10: a limit one byte under the payload size gives ErrSize.
			if n > 0 {
				if _, err := Open(kind, env, s.Public(), n-1); err != ErrSize {
					t.Errorf("kind %d n %d: want ErrSize, got %v", kind, n, err)
				}
			}
		}
		// Proves SPEC §10: a payload one byte over the limit is refused with ErrSize.
		env, err := Seal(kind, make([]byte, maxP+1), s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Open(kind, env, s.Public(), maxP); err != ErrSize {
			t.Errorf("kind %d: want ErrSize, got %v", kind, err)
		}
		// Proves SPEC §10: a negative limit counts as zero.
		env, _ = Seal(kind, nil, s)
		if _, err := Open(kind, env, s.Public(), -5); err != nil {
			t.Errorf("empty payload under negative limit: %v", err)
		}
		env, _ = Seal(kind, []byte{1}, s)
		if _, err := Open(kind, env, s.Public(), -5); err != ErrSize {
			t.Errorf("want ErrSize, got %v", err)
		}
	}
}

// Proves SPEC §10: the payload Open returns is a copy.
func TestOpenReturnsCopy(t *testing.T) {
	ks := newKeys(t)
	env, _ := Seal(Grant, []byte("abc"), ks.ecdsa)
	a, _ := Open(Grant, env, ks.ecdsa.Public(), 10)
	a[0] = 'X'
	b, _ := Open(Grant, env, ks.ecdsa.Public(), 10)
	if string(b) != "abc" {
		t.Fatal("payload shared")
	}
}

func TestPrefixSeparatesKinds(t *testing.T) {
	ks := newKeys(t)
	// Proves SPEC §10: a grant does not open as a statement, nor the reverse, under one key.
	for _, pair := range [][2]Kind{{Grant, Statement}, {Statement, Grant}} {
		env, err := Seal(pair[0], []byte("same"), ks.ecdsa)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Open(pair[1], env, ks.ecdsa.Public(), 100); err != ErrSignature {
			t.Errorf("%d as %d: want ErrSignature, got %v", pair[0], pair[1], err)
		}
	}
}

func TestKindAndAlgorithm(t *testing.T) {
	ks := newKeys(t)
	good, _ := Seal(Grant, []byte("x"), ks.ecdsa)
	rep, _ := Seal(Report, []byte("x"), ks.ed)
	// Proves SPEC §10: an unknown kind is refused.
	for _, k := range []Kind{0, 4, -1} {
		if _, err := Seal(k, nil, ks.ecdsa); err != ErrKind {
			t.Errorf("Seal kind %d: %v", k, err)
		}
		if _, err := Open(k, good, ks.ecdsa.Public(), 10); err != ErrKind {
			t.Errorf("Open kind %d: %v", k, err)
		}
		if k.Algorithm() != 0 {
			t.Errorf("kind %d has algorithm", k)
		}
	}
	// Proves SPEC §10: a key of the wrong algorithm for the kind is refused by Seal and Open.
	for _, c := range []struct {
		kind Kind
		s    Signer
	}{{Grant, ks.ed}, {Statement, ks.ed}, {Report, ks.ecdsa}} {
		if _, err := Seal(c.kind, nil, c.s); err != ErrAlgorithm {
			t.Errorf("Seal %d: %v", c.kind, err)
		}
		if _, err := Open(c.kind, good, c.s.Public(), 10); err != ErrAlgorithm {
			t.Errorf("Open %d: %v", c.kind, err)
		}
	}
	// Proves SPEC §10: a nil signer or the zero key is the wrong algorithm.
	if _, err := Seal(Grant, nil, nil); err != ErrAlgorithm {
		t.Errorf("nil signer: %v", err)
	}
	if _, err := Open(Grant, good, PublicKey{}, 10); err != ErrAlgorithm {
		t.Errorf("zero key: %v", err)
	}
	// Proves SPEC §10: the wrong key of the right algorithm gives ErrSignature.
	if _, err := Open(Grant, good, ks.ecdsa2.Public(), 10); err != ErrSignature {
		t.Errorf("wrong ecdsa key: %v", err)
	}
	if _, err := Open(Report, rep, ks.ed2.Public(), 10); err != ErrSignature {
		t.Errorf("wrong ed key: %v", err)
	}
	// Proves SPEC §10: kind and algorithm are checked before the size.
	if _, err := Open(Grant, bytes.Repeat([]byte("x"), 10000), ks.ed.Public(), 1); err != ErrAlgorithm {
		t.Errorf("order: %v", err)
	}
}

func TestBitFlips(t *testing.T) {
	ks := newKeys(t)
	for _, kind := range kinds {
		s := ks.signerFor(kind)
		env, _ := Seal(kind, []byte("hi"), s)
		// Proves SPEC §10: no single-bit change to an envelope still opens.
		for i := range env {
			for bit := 0; bit < 8; bit++ {
				alt := append([]byte(nil), env...)
				alt[i] ^= 1 << bit
				got, err := Open(kind, alt, s.Public(), 1000)
				if err == nil {
					t.Fatalf("kind %d: flip byte %d bit %d opened: %q", kind, i, bit, got)
				}
				checkHostile(t, err, alt)
			}
		}
	}
}

func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func mk(p, s string) string { return `{"payload":"` + p + `","signature":"` + s + `"}` }

const b64alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// withStray returns str with the last character's low bit set, which is a
// stray bit when the text is the canonical encoding of 1, 2, 4 or 5 mod 3
// bytes (the final character then carries 2 or 4 unused low bits, zero in the
// canonical text). Both a 5-byte payload and a 64-byte signature qualify.
func withStray(str string) string {
	i := strings.IndexByte(b64alpha, str[len(str)-1])
	return str[:len(str)-1] + string(b64alpha[i|1])
}

func TestForm(t *testing.T) {
	ks := newKeys(t)
	for _, kind := range kinds {
		s := ks.signerFor(kind)
		env, err := Seal(kind, []byte("hello"), s)
		if err != nil {
			t.Fatal(err)
		}
		p, sg, ok := splitEnvelope(env)
		if !ok {
			t.Fatal("split")
		}
		sigBytes, _ := base64.RawURLEncoding.DecodeString(sg)
		good := string(env)
		bs := string(rune(92)) // a backslash, for JSON escapes
		cases := []struct {
			name string
			in   string
		}{
			// Proves SPEC §10: leading whitespace is refused.
			{"leading space", " " + good},
			// Proves SPEC §10: a trailing newline is refused.
			{"trailing newline", good + "\n"},
			// Proves SPEC §10: a space after the colon is refused.
			{"space after colon", strings.Replace(good, `"payload":`, `"payload": `, 1)},
			// Proves SPEC §10: members in the other order are refused.
			{"reordered", `{"signature":"` + sg + `","payload":"` + p + `"}`},
			// Proves SPEC §10: a third member is refused.
			{"third member", good[:len(good)-1] + `,"x":"y"}`},
			// Proves SPEC §10: a repeated member is refused.
			{"repeated payload", good[:len(good)-1] + `,"payload":"` + p + `"}`},
			// Proves SPEC §10: a JSON escape in a member name is refused.
			{"escaped name", `{"` + bs + `u0070ayload":"` + p + `","signature":"` + sg + `"}`},
			// Proves SPEC §10: an escape inside a string value is refused.
			{"escaped value", mk(bs+`u0041`+p[1:], sg)},
			// Proves SPEC §10: padding on the payload is refused.
			{"payload padding", mk(p+"=", sg)},
			// Proves SPEC §10: padding on the signature is refused.
			{"signature padding", mk(p, sg+"==")},
			// Proves SPEC §10: base64url with non-zero trailing bits in the payload is refused.
			{"payload stray bits", mk(withStray(p), sg)},
			// Proves SPEC §10: base64url with non-zero trailing bits in the signature is refused.
			{"signature stray bits", mk(p, withStray(sg))},
			// Proves SPEC §10: the standard-alphabet "+" is refused.
			{"plus", mk("a+b", sg)},
			// Proves SPEC §10: the standard-alphabet "/" is refused.
			{"slash", mk(p, "a/b"+sg[3:])},
			// Proves SPEC §10: an empty signature is refused.
			{"empty signature", mk(p, "")},
			// Proves SPEC §10: a 63-byte signature is refused.
			{"signature 63", mk(p, enc(sigBytes[:63]))},
			// Proves SPEC §10: a 65-byte signature is refused.
			{"signature 65", mk(p, enc(append(append([]byte(nil), sigBytes...), 0)))},
			// Proves SPEC §10: a JSON array is refused.
			{"array", `["` + p + `","` + sg + `"]`},
			// Proves SPEC §10: empty input is refused.
			{"empty", ""},
			// Proves SPEC §10: null is refused.
			{"null", "null"},
			// Proves SPEC §10: an object with no members is refused.
			{"empty object", "{}"},
			// Proves SPEC §10: a quote inside a string is refused.
			{"quote in payload", mk(p[:2]+`"`+p[2:], sg)},
		}
		for _, c := range cases {
			if c.in == good {
				t.Errorf("%s: case equals the good envelope", c.name)
			}
			got, err := Open(kind, []byte(c.in), s.Public(), 1000)
			if err == nil {
				t.Errorf("kind %d %s: opened %q", kind, c.name, got)
				continue
			}
			if err != ErrForm && err != ErrSize {
				t.Errorf("kind %d %s: got %v", kind, c.name, err)
			}
			if got != nil {
				t.Errorf("%s: payload returned with error", c.name)
			}
			checkHostile(t, err, []byte(c.in))
		}
	}
}

// Proves SPEC §10: the stray-bits cases are real, since the lenient decoder accepts them.
func TestStrayBitsConstruction(t *testing.T) {
	// One byte encodes to two characters: 6 bits, then 2 bits and 4 unused
	// bits. "QQ" decodes to 0x41 with the unused bits zero; "QR" has the same
	// byte but a set low bit in the second character.
	if _, err := b64.DecodeString("QQ"); err != nil {
		t.Fatal(err)
	}
	if _, err := b64.DecodeString("QR"); err == nil {
		t.Fatal("strict decoder accepted stray bits")
	}
	if v, err := base64.RawURLEncoding.DecodeString("QR"); err != nil || v[0] != 0x41 {
		t.Fatal("lenient decoder should accept QR")
	}
	// The stray variants used in TestForm must differ from the canonical text.
	for _, str := range []string{enc([]byte("hello")), enc(make([]byte, 64))} {
		if withStray(str) == str {
			t.Errorf("%q has no stray variant", str)
		}
	}
}

// Proves SPEC §10: an envelope too long for the limit is refused by length alone.
func TestSizeBeforeDecoding(t *testing.T) {
	ks := newKeys(t)
	huge := bytes.Repeat([]byte("!"), 1<<20)
	if _, err := Open(Grant, huge, ks.ecdsa.Public(), 10); err != ErrSize {
		t.Errorf("want ErrSize, got %v", err)
	}
	for n := 0; n < 40; n++ {
		env, _ := Seal(Grant, make([]byte, n), ks.ecdsa)
		if len(env) != maxEnvelopeLen(n) {
			t.Errorf("n %d: envelope %d, computed %d", n, len(env), maxEnvelopeLen(n))
		}
	}
	if maxEnvelopeLen(int(^uint(0)>>1)) <= 0 {
		t.Error("overflow")
	}
}

func rsOf(sig []byte) (r, s *big.Int) {
	return new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
}

func rsBytes(r, s *big.Int) []byte {
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out
}

func TestECDSACanonicalForm(t *testing.T) {
	ks := newKeys(t)
	pub := ks.ecdsa.Public()
	payload := []byte("canonical")
	msg := append([]byte(prefixGrant), payload...)
	sig, err := ks.ecdsa.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	r, s := rsOf(sig)
	n := elliptic.P256().Params().N
	open := func(sg []byte) error {
		_, err := Open(Grant, buildEnvelope(enc(payload), enc(sg)), pub, 100)
		return err
	}
	if err := open(sig); err != nil {
		t.Fatalf("good signature: %v", err)
	}
	// Proves SPEC §10: the high-s twin of a valid signature is refused, though the standard library accepts it.
	twin := new(big.Int).Sub(n, s)
	pubBytes, _ := base64.RawURLEncoding.DecodeString(pub.String())
	ek, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pubBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.Verify(ek, digest(msg), r, twin) {
		t.Fatal("the high-s twin should verify under the standard library")
	}
	if err := open(rsBytes(r, twin)); err != ErrForm {
		t.Errorf("high-s twin: %v", err)
	}
	zero := new(big.Int)
	for name, c := range map[string][2]*big.Int{
		// Proves SPEC §10: r = 0 is refused.
		"r zero": {zero, s},
		// Proves SPEC §10: s = 0 is refused.
		"s zero": {r, zero},
		// Proves SPEC §10: r = N is refused.
		"r N": {n, s},
		// Proves SPEC §10: s = N is refused.
		"s N": {r, n},
	} {
		if err := open(rsBytes(c[0], c[1])); err != ErrForm {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestFileSignerLowS(t *testing.T) {
	ks := newKeys(t)
	n := elliptic.P256().Params().N
	half := new(big.Int).Rsh(n, 1)
	// Proves SPEC §10: the file signer always emits a low-s signature that opens.
	for i := 0; i < 200; i++ {
		payload := []byte(fmt.Sprintf("message %d", i))
		sig, err := ks.ecdsa.Sign(append([]byte(prefixStatement), payload...))
		if err != nil || len(sig) != 64 {
			t.Fatalf("sign: %v len %d", err, len(sig))
		}
		_, s := rsOf(sig)
		if s.Cmp(half) > 0 {
			t.Fatalf("message %d: high s", i)
		}
		if _, err := Open(Statement, buildEnvelope(enc(payload), enc(sig)), ks.ecdsa.Public(), 100); err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
	}
}

func TestEd25519Signature(t *testing.T) {
	ks := newKeys(t)
	payload := []byte("report")
	sig, _ := ks.ed.Sign(append([]byte(prefixReport), payload...))
	// Proves SPEC §10: an Ed25519 signature must be exactly 64 bytes.
	for _, sg := range [][]byte{nil, sig[:63], append(append([]byte(nil), sig...), 0)} {
		if _, err := Open(Report, buildEnvelope(enc(payload), enc(sg)), ks.ed.Public(), 100); err != ErrForm {
			t.Errorf("len %d: %v", len(sg), err)
		}
	}
	// Proves SPEC §10: an Ed25519 signature that does not verify is ErrSignature.
	bad := append([]byte(nil), sig...)
	bad[0] ^= 1
	if _, err := Open(Report, buildEnvelope(enc(payload), enc(bad)), ks.ed.Public(), 100); err != ErrSignature {
		t.Errorf("bad: %v", err)
	}
}

func TestParsePublicKey(t *testing.T) {
	ks := newKeys(t)
	for _, s := range []Signer{ks.ecdsa, ks.ed} {
		k := s.Public()
		// Proves SPEC §10: a key parses from its own text and compares equal with ==.
		a, err := ParsePublicKey(k.Algorithm(), k.String())
		if err != nil {
			t.Fatal(err)
		}
		b, _ := ParsePublicKey(k.Algorithm(), k.String())
		if a != b || a != k || a.String() != k.String() || a.IsZero() {
			t.Error("round trip")
		}
	}
	// Proves SPEC §10: the zero key is no key.
	var z PublicKey
	if !z.IsZero() || z.Algorithm() != 0 || z.String() != "" {
		t.Error("zero key")
	}

	ec := ks.ecdsa.Public().String()
	ed := ks.ed.Public().String()
	raw, _ := base64.RawURLEncoding.DecodeString(ec)
	compressed := append([]byte{0x02}, raw[1:33]...)
	offCurve := append([]byte(nil), raw...)
	offCurve[64] ^= 1
	cases := []struct {
		name string
		alg  Algorithm
		text string
	}{
		// Proves SPEC §10: a P-256 key of the wrong length is refused.
		{"ecdsa short", ECDSAP256, enc(raw[:64])},
		{"ecdsa long", ECDSAP256, enc(append(append([]byte(nil), raw...), 0))},
		// Proves SPEC §10: a compressed point is refused.
		{"compressed", ECDSAP256, enc(compressed)},
		// Proves SPEC §10: a point not on the curve is refused.
		{"off curve", ECDSAP256, enc(offCurve)},
		// Proves SPEC §10: padding in a key's base64url is refused.
		{"padding", Ed25519, ed + "="},
		// Proves SPEC §10: a key of the other algorithm is refused.
		{"ecdsa as ed", Ed25519, ec},
		{"ed as ecdsa", ECDSAP256, ed},
		// Proves SPEC §10: empty text is refused.
		{"empty", ECDSAP256, ""},
		{"empty ed", Ed25519, ""},
		// Proves SPEC §10: an unknown algorithm is refused.
		{"unknown alg", 0, ed},
		{"ed short", Ed25519, enc(make([]byte, 31))},
		// Proves SPEC §10: standard-alphabet characters in a key are refused.
		{"standard alphabet", Ed25519, "+" + ed[1:]},
	}
	for _, c := range cases {
		k, err := ParsePublicKey(c.alg, c.text)
		if err != ErrKey {
			t.Errorf("%s: %v", c.name, err)
		}
		if !k.IsZero() {
			t.Errorf("%s: key returned with error", c.name)
		}
		checkHostile(t, err, []byte(c.text))
	}
	// Proves SPEC §10: stray bits in a key's base64url are refused (a 32-byte key
	// ends in a character with 4 unused bits; set one).
	if _, err := ParsePublicKey(Ed25519, withStray(enc(make([]byte, 32)))); err != ErrKey {
		t.Errorf("stray bits: %v", err)
	}
}

func TestECDSASignerFromPEM(t *testing.T) {
	good, err := GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §10: the key GenerateECDSAKey writes is accepted.
	if _, err := ECDSASignerFromPEM(good); err != nil {
		t.Fatal(err)
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384der, _ := x509.MarshalPKCS8PrivateKey(p384)
	_, edpriv, _ := ed25519.GenerateKey(rand.Reader)
	eddder, _ := x509.MarshalPKCS8PrivateKey(edpriv)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sec1, _ := x509.MarshalECPrivateKey(p256)
	pk8, _ := x509.MarshalPKCS8PrivateKey(p256)
	blk := func(typ string, der []byte, h map[string]string) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: typ, Headers: h, Bytes: der})
	}
	cases := []struct {
		name string
		in   []byte
	}{
		// Proves SPEC §10: a key on another curve is refused.
		{"p384", blk("PRIVATE KEY", p384der, nil)},
		// Proves SPEC §10: another kind of key is refused.
		{"ed25519", blk("PRIVATE KEY", eddder, nil)},
		// Proves SPEC §10: a block of another type is refused.
		{"ec private key", blk("EC PRIVATE KEY", sec1, nil)},
		// Proves SPEC §10: two blocks are refused.
		{"two blocks", append(append([]byte(nil), good...), good...)},
		// Proves SPEC §10: bytes after the block are refused.
		{"trailing text", append(append([]byte(nil), good...), "junk"...)},
		{"trailing newline", append(append([]byte(nil), good...), '\n')},
		// Proves SPEC §10: bytes before the block are refused.
		{"leading text", append([]byte("junk\n"), good...)},
		// Proves SPEC §10: a block with headers is refused.
		{"headers", blk("PRIVATE KEY", pk8, map[string]string{"X": "y"})},
		// Proves SPEC §10: garbage is refused.
		{"garbage", []byte("not a pem")},
		{"empty", nil},
		{"bad der", blk("PRIVATE KEY", []byte("nope"), nil)},
	}
	for _, c := range cases {
		s, err := ECDSASignerFromPEM(c.in)
		if err != ErrKey || s != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		checkHostile(t, err, c.in)
	}
}

func TestEd25519SignerShortKey(t *testing.T) {
	// Proves SPEC §10: an Ed25519 key of the wrong length is refused.
	for _, n := range []int{0, 31, 32, 63, 65} {
		if s, err := Ed25519Signer(make(ed25519.PrivateKey, n)); err != ErrKey || s != nil {
			t.Errorf("len %d: %v", n, err)
		}
	}
}

type fakeSigner struct {
	pub PublicKey
	sig []byte
	err error
}

func (f fakeSigner) Public() PublicKey           { return f.pub }
func (f fakeSigner) Sign([]byte) ([]byte, error) { return f.sig, f.err }

func TestFaultySigner(t *testing.T) {
	ks := newKeys(t)
	n := elliptic.P256().Params().N
	highS := rsBytes(big.NewInt(1), new(big.Int).Sub(n, big.NewInt(1)))
	other, _ := ks.ecdsa.Sign([]byte("other"))
	sentinel := errors.New("device failed")
	pub := ks.ecdsa.Public()
	// Proves SPEC §10: a signer that returns garbage cannot make Seal return an envelope.
	for name, f := range map[string]fakeSigner{
		"repeated":        {pub, bytes.Repeat([]byte{7}, 64), nil},
		"zeros":           {pub, make([]byte, 64), nil},
		"short":           {pub, []byte{1, 2, 3}, nil},
		"nil":             {pub, nil, nil},
		"high s":          {pub, highS, nil},
		"another message": {pub, other, nil},
	} {
		env, err := Seal(Grant, []byte("x"), f)
		if err == nil || env != nil {
			t.Errorf("%s: env %q err %v", name, env, err)
		}
	}
	env, err := Seal(Grant, []byte("x"), fakeSigner{pub, nil, sentinel})
	if err != sentinel || env != nil {
		t.Errorf("signer error: %v", err)
	}
	// A signer whose signatures belong to another key.
	sg, _ := ks.ecdsa2.Sign(append([]byte(prefixGrant), 'x'))
	if env, err := Seal(Grant, []byte("x"), fakeSigner{pub, sg, nil}); err != ErrSignature || env != nil {
		t.Errorf("wrong key: %v", err)
	}
	if env, err := Seal(Report, []byte("x"), fakeSigner{ks.ed.Public(), make([]byte, 64), nil}); err == nil || env != nil {
		t.Errorf("ed garbage: %v", err)
	}
}
