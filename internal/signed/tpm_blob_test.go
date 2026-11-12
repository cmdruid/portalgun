package signed

import (
	"bytes"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

// sampleTPMPublic is a public area of the accepted kind with a real P-256
// point, as a TPM writes it.
func sampleTPMPublic(t testing.TB) []byte {
	t.Helper()
	pemBytes, err := GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := ECDSASignerFromPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := decodeOneSpelling(s.Public().String())
	p := keyTemplate()
	p.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: raw[1:33]},
		Y: tpm2.TPM2BECCParameter{Buffer: raw[33:]},
	})
	return tpm2.Marshal(p)
}

// Proves SPEC §12: the primary key the grant key is made under is the TCG's standard ECC storage root key, derived again on the spot.
func TestSRKTemplateIsStandard(t *testing.T) {
	if !bytes.Equal(tpm2.Marshal(srkTemplate()), tpm2.Marshal(tpm2.ECCSRKTemplate)) {
		t.Fatal("the storage root template is not the standard one")
	}
}

// Proves SPEC §12: the TPM key is an ECDSA P-256 SHA-256 signing key that cannot leave the TPM, and is neither restricted nor able to decrypt.
func TestKeyTemplate(t *testing.T) {
	k := keyTemplate()
	a := k.ObjectAttributes
	if !a.FixedTPM || !a.FixedParent || !a.SensitiveDataOrigin || !a.UserWithAuth || !a.SignEncrypt ||
		a.Decrypt || a.Restricted || a.STClear || a.AdminWithPolicy || a.NoDA || a.EncryptedDuplication {
		t.Fatalf("attributes: %+v", a)
	}
	e, err := k.Parameters.ECCDetail()
	if err != nil || e.CurveID != tpm2.TPMECCNistP256 || e.Scheme.Scheme != tpm2.TPMAlgECDSA {
		t.Fatalf("parameters: %v", err)
	}
	h, err := e.Scheme.Details.ECDSA()
	if err != nil || h.HashAlg != tpm2.TPMAlgSHA256 {
		t.Fatalf("scheme: %v", err)
	}
}

// Proves SPEC §12: a key file in its one form is read back exactly; every other form is refused with a fixed error.
func TestParseTPMBlob(t *testing.T) {
	pub := sampleTPMPublic(t)
	priv := bytes.Repeat([]byte{7}, 100)
	good := encodeTPMBlob(pub, priv)
	k, err := parseTPMBlob(good)
	if err != nil || !bytes.Equal(k.public, pub) || !bytes.Equal(k.private, priv) || k.pub.Algorithm() != ECDSAP256 {
		t.Fatalf("good blob: %v", err)
	}
	p, _ := tpm2.Unmarshal[tpm2.TPMTPublic](pub)
	p.ObjectAttributes.Restricted = true
	restricted := tpm2.Marshal(*p)
	p.ObjectAttributes.Restricted = false
	p.NameAlg = tpm2.TPMAlgSHA384
	sha384 := tpm2.Marshal(*p)
	offCurve := append([]byte(nil), pub...)
	offCurve[len(offCurve)-1] ^= 1

	cases := []struct {
		name string
		blob []byte
	}{
		// Proves SPEC §12: an empty key file is refused.
		{"empty", nil},
		// Proves SPEC §12: a key file without the magic is refused.
		{"no magic", good[1:]},
		// Proves SPEC §12: a key file of another version is refused.
		{"version 2", append(append([]byte(tpmBlobMagic), 2), good[len(tpmBlobMagic)+1:]...)},
		// Proves SPEC §12: a key file cut short is refused.
		{"truncated", good[:len(good)-1]},
		// Proves SPEC §12: a key file with bytes after its last part is refused.
		{"trailing", append(append([]byte(nil), good...), 0)},
		// Proves SPEC §12: a key file over the size limit is refused.
		{"oversized", append(append([]byte(nil), good...), make([]byte, MaxTPMBlob)...)},
		// Proves SPEC §12: a key file with an empty private part is refused.
		{"empty private", encodeTPMBlob(pub, nil)},
		// Proves SPEC §12: a key file whose private part is over its limit is refused.
		{"private too long", encodeTPMBlob(pub, make([]byte, maxTPMPrivate+1))},
		// Proves SPEC §12: a key file for a restricted key is refused.
		{"restricted", encodeTPMBlob(restricted, priv)},
		// Proves SPEC §12: a key file for a key named with another hash is refused.
		{"other name hash", encodeTPMBlob(sha384, priv)},
		// Proves SPEC §12: a key file whose point is not on the curve is refused.
		{"point off the curve", encodeTPMBlob(offCurve, priv)},
		// Proves SPEC §12: a key file whose public area has bytes after it is refused.
		{"public with a spare byte", encodeTPMBlob(append(append([]byte(nil), pub...), 0), priv)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := parseTPMBlob(c.blob); err != ErrTPMKey {
				t.Fatalf("got %v, want ErrTPMKey", err)
			}
		})
	}
}

// Proves SPEC §12: reading the TPM key file, which is read from disk, never panics, never accepts two spellings of one key, and refuses with a fixed error.
func FuzzParseTPMBlob(f *testing.F) {
	pub := sampleTPMPublic(f)
	good := encodeTPMBlob(pub, bytes.Repeat([]byte{7}, 126))
	f.Add(good)
	f.Add(good[:len(good)-1])
	f.Add([]byte(tpmBlobMagic))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		k, err := parseTPMBlob(data)
		if err != nil {
			if err != ErrTPMKey {
				t.Fatalf("error %v", err)
			}
			return
		}
		if !bytes.Equal(encodeTPMBlob(k.public, k.private), data) {
			t.Fatal("accepted a key file that is not in its one form")
		}
		if k.pub.Algorithm() != ECDSAP256 {
			t.Fatal("accepted a key that is not P-256")
		}
	})
}
