package signed

import "testing"

// Proves SPEC §10: the prefix differs for a grant, a tunnel statement and a report, so an object sealed as one kind never opens as another, in either direction, with the key that kind asks for.
func TestNoKindOpensAsAnother(t *testing.T) {
	ks := newKeys(t)
	kinds := []Kind{Grant, Statement, Report}
	for _, sealed := range kinds {
		env, err := Seal(sealed, []byte("same payload"), ks.signerFor(sealed))
		if err != nil {
			t.Fatal(err)
		}
		// Opened as its own kind, under its own key, it opens.
		if _, err := Open(sealed, env, ks.signerFor(sealed).Public(), 100); err != nil {
			t.Fatalf("kind %d as itself: %v", sealed, err)
		}
		for _, asked := range kinds {
			if asked == sealed {
				continue
			}
			// The key is of the algorithm the asked kind requires, so that
			// the refusal is the envelope's or the signature's and not a
			// mismatch of keys. (An Ed25519 signature is not always a
			// canonical ECDSA one, so a report asked for as a grant may be
			// refused as ErrForm before the signature is checked.)
			_, err := Open(asked, env, ks.signerFor(asked).Public(), 100)
			if err != ErrSignature && err != ErrForm {
				t.Errorf("kind %d opened as kind %d: %v; want ErrSignature or ErrForm", sealed, asked, err)
			}
		}
	}
}
