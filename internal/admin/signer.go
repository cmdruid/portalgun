package admin

import (
	"errors"
	"io/fs"

	"github.com/cmdruid/portalgun/internal/registry"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
)

// The signing key's file, in the keys sub-directory, and the kind the
// registry records for it.
const (
	keysDir        = "keys"
	grantKeyFile   = "grant.pem"
	signerKindFile = "file"
	maxKeyFile     = 4096
)

// Reasons the signer cannot be had. Each is a fixed text.
var (
	errSignerMissing   = errors.New("the registry records a signing key but the key file is missing")
	errSignerUnusable  = errors.New("the signing key file cannot be read or is not a valid key")
	errSignerDiffers   = errors.New("the signing key file is not the key the registry records")
	errSignerKind      = errors.New("the registry records a kind of signing key this program cannot use")
	errSignerStorage   = errors.New("the signing key cannot be made or recorded")
	errSignerRecordBad = errors.New("the registry refused the signing key")
)

// loadSigner returns the admin's signer (SPEC §12). The key is made at first
// use and only then: when the registry records no signer and no key file
// exists. A recorded signer whose key cannot be loaded, or is not the one
// recorded, is refused, and no new key is ever made in its place. Other
// kinds of signer (a TPM) are added here.
func loadSigner(dir *state.Dir, reg *registry.Registry) (signed.Signer, error) {
	sg, err := reg.GetSigning()
	if err != nil {
		return nil, errSignerStorage
	}
	keys, err := dir.Sub(keysDir)
	if err != nil {
		return nil, errSignerStorage
	}
	if sg.SignerKind != "" && sg.SignerKind != signerKindFile {
		return nil, errSignerKind
	}
	pemBytes, rerr := keys.Read(grantKeyFile, maxKeyFile)
	missing := errors.Is(rerr, fs.ErrNotExist)
	if rerr != nil && !missing {
		return nil, errSignerUnusable
	}
	if missing {
		if sg.SignerKind != "" {
			return nil, errSignerMissing
		}
		pemBytes, err = signed.GenerateECDSAKey()
		if err != nil {
			return nil, errSignerStorage
		}
		if err := keys.WriteOnce(grantKeyFile, pemBytes); err != nil {
			return nil, errSignerStorage
		}
	}
	s, err := signed.ECDSASignerFromPEM(pemBytes)
	if err != nil {
		return nil, errSignerUnusable
	}
	pub := s.Public().String()
	if sg.SignerKind == "" {
		if err := reg.SetSigner(signerKindFile, pub); err != nil {
			return nil, errSignerRecordBad
		}
	} else if sg.SignerKey != pub {
		return nil, errSignerDiffers
	}
	return s, nil
}
