package signed

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func FuzzOpen(f *testing.F) {
	ks := newKeys(f)
	for _, kind := range kinds {
		for _, p := range [][]byte{nil, []byte("hello"), bytes.Repeat([]byte{1}, 50)} {
			env, err := Seal(kind, p, ks.signerFor(kind))
			if err != nil {
				f.Fatal(err)
			}
			f.Add(env, uint8(kind), int16(100))
			f.Add(append([]byte(" "), env...), uint8(kind), int16(100))
			f.Add(append(append([]byte(nil), env...), '\n'), uint8(kind), int16(100))
			f.Add(bytes.Replace(env, []byte(`":"`), []byte(`": "`), 1), uint8(kind), int16(100))
			f.Add(bytes.Replace(env, []byte("payload"), []byte(string(rune(92))+"u0070ayload"), 1), uint8(kind), int16(100))
			f.Add(env, uint8(kind), int16(0))
		}
	}
	for _, s := range []string{"", "null", "{}", `["a","b"]`, `{"payload":"","signature":""}`, `{"payload":"QR","signature":"=="}`} {
		f.Add([]byte(s), uint8(1), int16(10))
	}
	f.Fuzz(func(t *testing.T, data []byte, kind uint8, lim int16) {
		k := Kind(kind % 4)
		key := ks.ecdsa.Public()
		if k == Report {
			key = ks.ed.Public()
		}
		got, err := Open(k, data, key, int(lim))
		if err != nil {
			if got != nil {
				t.Fatal("payload with error")
			}
			if !isPkgErr(err) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		if len(got) > max(int(lim), 0) {
			t.Fatalf("payload %d longer than max %d", len(got), lim)
		}
		// Canonical form is a fixed point: rebuilding from the decoded parts gives the input.
		p := base64.RawURLEncoding.EncodeToString(got)
		head, mid, tail := len(envHead), len(envMid), len(envTail)
		if len(data) < head+len(p)+mid+tail {
			t.Fatal("opened envelope too short")
		}
		s := string(data[head+len(p)+mid : len(data)-tail])
		sig, err := base64.RawURLEncoding.Strict().DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(buildEnvelope(p, base64.RawURLEncoding.EncodeToString(sig)), data) {
			t.Fatal("not a fixed point")
		}
	})
}

func FuzzParsePublicKey(f *testing.F) {
	ks := newKeys(f)
	f.Add(uint8(1), ks.ecdsa.Public().String())
	f.Add(uint8(2), ks.ed.Public().String())
	f.Add(uint8(1), ks.ed.Public().String())
	f.Add(uint8(2), ks.ecdsa.Public().String())
	f.Add(uint8(1), "")
	f.Add(uint8(2), "AAAA=")
	f.Fuzz(func(t *testing.T, alg uint8, text string) {
		k, err := ParsePublicKey(Algorithm(alg%3), text)
		if err != nil {
			if err != ErrKey || !k.IsZero() {
				t.Fatal("bad refusal")
			}
			return
		}
		if k.String() != text {
			t.Fatal("String differs from input")
		}
	})
}
