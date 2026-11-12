package signed

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/google/go-tpm/tpm2"
)

// The reasons a key held by a TPM cannot be used. Their texts are fixed and
// never contain the key's bytes.
var (
	// ErrTPM: the TPM cannot be opened or reached, or failed a command.
	ErrTPM = errors.New("signed: the TPM cannot be reached or did not do what was asked")
	// ErrTPMKey: the key file is not one this TPM can load as a key of the
	// one accepted kind (ECDSA P-256 signing, bound to this TPM).
	ErrTPMKey = errors.New("signed: not a key of the accepted kind that this TPM can use")
)

// MaxTPMBlob is the largest key file a TPM signer reads, in bytes.
const MaxTPMBlob = 4096

// The key file's layout, version 1:
//
//	"portalgun tpm key\n"   the magic, 18 bytes
//	0x01                    the version
//	u16 big-endian, bytes   the key's public area (a TPMT_PUBLIC)
//	u16 big-endian, bytes   its private area as the TPM wrapped it (the
//	                        contents of a TPM2B_PRIVATE)
//
// and nothing after. The public area must be exactly keyTemplate with a
// P-256 point in it, written as the TPM writes it.
const (
	tpmBlobMagic   = "portalgun tpm key\n"
	tpmBlobVersion = 1
	maxTPMPublic   = 512
	maxTPMPrivate  = 1024
)

// tpmKey is a parsed key file.
type tpmKey struct {
	public  []byte // the TPMT_PUBLIC as written
	private []byte // the TPM2B_PRIVATE's contents
	pub     PublicKey
}

// keyTemplate is the public area of the admin's TPM key before the TPM fills
// in the point: ECDSA on P-256 with SHA-256, a signing key that is neither
// restricted nor able to decrypt, made in the TPM (sensitiveDataOrigin),
// unable to leave it or its parent (fixedTPM, fixedParent), used with its
// authorization value (userWithAuth). The authorization value is empty in
// this version: the admin directory is root's alone and the key is bound to
// the machine. A password would be set in Create's InSensitive and given in
// the sessions of Load's child commands; nothing in this layout prevents it.
// It is built anew on each call so that no value is shared.
func keyTemplate() tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			SignEncrypt:         true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
			Scheme: tpm2.TPMTECCScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
			},
			CurveID: tpm2.TPMECCNistP256,
			KDF:     tpm2.TPMTKDFScheme{Scheme: tpm2.TPMAlgNull},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{}),
	}
}

// srkTemplate is the TCG's standard ECC P-256 storage root key template
// (TCG TPM v2.0 Provisioning Guidance), the same as the library's
// tpm2.ECCSRKTemplate, built anew on each call so that no value is shared.
// From the owner hierarchy it derives the same primary key every time on one
// TPM, so the primary need not be kept.
func srkTemplate() tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			NoDA:                true,
			Restricted:          true,
			Decrypt:             true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Symmetric: tpm2.TPMTSymDefObject{
				Algorithm: tpm2.TPMAlgAES,
				KeyBits:   tpm2.NewTPMUSymKeyBits(tpm2.TPMAlgAES, tpm2.TPMKeyBits(128)),
				Mode:      tpm2.NewTPMUSymMode(tpm2.TPMAlgAES, tpm2.TPMAlgCFB),
			},
			CurveID: tpm2.TPMECCNistP256,
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
			Y: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
		}),
	}
}

// checkKeyPublic accepts a public area only if it is exactly keyTemplate
// with a P-256 point in it, in the one way of writing it, and returns that
// point as a PublicKey. Anything else is ErrTPMKey.
func checkKeyPublic(public []byte) (pub PublicKey, err error) {
	// The library's decoder works by reflection on hostile bytes; whatever
	// it does with them, the answer is a refusal.
	defer func() {
		if recover() != nil {
			pub, err = PublicKey{}, ErrTPMKey
		}
	}()
	if len(public) == 0 || len(public) > maxTPMPublic {
		return PublicKey{}, ErrTPMKey
	}
	p, err := tpm2.Unmarshal[tpm2.TPMTPublic](public)
	if err != nil || p.Type != tpm2.TPMAlgECC {
		return PublicKey{}, ErrTPMKey
	}
	pt, err := p.Unique.ECC()
	if err != nil || len(pt.X.Buffer) > 32 || len(pt.Y.Buffer) > 32 {
		return PublicKey{}, ErrTPMKey
	}
	want := keyTemplate()
	want.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{X: pt.X, Y: pt.Y})
	if !bytes.Equal(tpm2.Marshal(want), public) {
		return PublicKey{}, ErrTPMKey
	}
	point := make([]byte, 65)
	point[0] = 4
	copy(point[1+32-len(pt.X.Buffer):33], pt.X.Buffer)
	copy(point[33+32-len(pt.Y.Buffer):], pt.Y.Buffer)
	pub, err = ParsePublicKey(ECDSAP256, b64.EncodeToString(point))
	if err != nil {
		return PublicKey{}, ErrTPMKey
	}
	return pub, nil
}

// encodeTPMBlob writes a key file.
func encodeTPMBlob(public, private []byte) []byte {
	out := make([]byte, 0, len(tpmBlobMagic)+1+2+len(public)+2+len(private))
	out = append(out, tpmBlobMagic...)
	out = append(out, tpmBlobVersion)
	out = binary.BigEndian.AppendUint16(out, uint16(len(public)))
	out = append(out, public...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(private)))
	out = append(out, private...)
	return out
}

// parseTPMBlob reads a key file. It is input read from disk, so it is
// strict: the size limit, the magic, the version, each part's length within
// its limit and the input, nothing after the last part, and a public area
// that checkKeyPublic accepts. Every refusal is ErrTPMKey. It does not
// show that the private part is this TPM's: only loading it can.
func parseTPMBlob(blob []byte) (tpmKey, error) {
	if len(blob) > MaxTPMBlob || !bytes.HasPrefix(blob, []byte(tpmBlobMagic)) {
		return tpmKey{}, ErrTPMKey
	}
	rest := blob[len(tpmBlobMagic):]
	if len(rest) < 1 || rest[0] != tpmBlobVersion {
		return tpmKey{}, ErrTPMKey
	}
	rest = rest[1:]
	public, rest, ok := lengthPrefixed(rest, maxTPMPublic)
	if !ok {
		return tpmKey{}, ErrTPMKey
	}
	private, rest, ok := lengthPrefixed(rest, maxTPMPrivate)
	if !ok || len(rest) != 0 {
		return tpmKey{}, ErrTPMKey
	}
	pub, err := checkKeyPublic(public)
	if err != nil {
		return tpmKey{}, ErrTPMKey
	}
	return tpmKey{
		public:  append([]byte(nil), public...),
		private: append([]byte(nil), private...),
		pub:     pub,
	}, nil
}

// lengthPrefixed takes one part of 1 to max bytes after a two-byte length.
func lengthPrefixed(b []byte, max int) (part, rest []byte, ok bool) {
	if len(b) < 2 {
		return nil, nil, false
	}
	n := int(binary.BigEndian.Uint16(b))
	b = b[2:]
	if n == 0 || n > max || n > len(b) {
		return nil, nil, false
	}
	return b[:n], b[n:], true
}
