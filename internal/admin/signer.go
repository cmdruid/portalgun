package admin

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/cmdruid/portalgun/internal/registry"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
)

// The signing key's files, in the keys sub-directory, and the kinds the
// registry records for them.
const (
	keysDir        = "keys"
	grantKeyFile   = "grant.pem" // the private key itself
	grantTPMFile   = "grant.tpm" // the key file only this host's TPM can use
	signerKindFile = "file"
	signerKindTPM  = "tpm"
	maxKeyFile     = 4096
)

// Reasons the signer cannot be had. Each is a fixed text.
var (
	errSignerMissing     = errors.New("the registry records a signing key but the key file is missing")
	errSignerUnusable    = errors.New("the signing key file cannot be read or is not a valid key")
	errSignerDiffers     = errors.New("the signing key file is not the key the registry records")
	errSignerKind        = errors.New("the registry records a kind of signing key this program cannot use")
	errSignerStorage     = errors.New("the signing key cannot be made or recorded")
	errSignerRecordBad   = errors.New("the registry refused the signing key")
	errSignerFlag        = errors.New("--signer is file or tpm")
	errSignerKindChanged = errors.New("--signer names another kind of signing key than the registry records; nothing is signed")
	errSignerBoth        = errors.New("the admin directory holds both a key file and a TPM key file and the registry records neither; nothing is signed")
	errTPMOpen           = errors.New("the TPM cannot be opened or does not answer")
	errTPMCreate         = errors.New("the TPM could not make the signing key")
	errSignerTPMLoad     = errors.New("the TPM cannot use the signing key file: it is not this TPM's, or it is damaged")
)

// validSignerFlag reports whether k is a value of --signer: "" when it was
// not given, "file" or "tpm".
func validSignerFlag(k string) bool {
	return k == "" || k == signerKindFile || k == signerKindTPM
}

// loadSigner returns the admin's signer (SPEC §12), the same one for the
// rest of the run.
//
// The key is made at first use and only then: when the registry records no
// signer and no key file of either kind exists. Its kind is then the one
// --signer names, "file" by default. A key file that exists while the
// registry records nothing (a run stopped between writing it and recording
// it) is loaded and recorded, never replaced. Once a kind is recorded it is
// the kind used, and --signer naming another is refused: the registry
// refuses to sign if the kind changes. A recorded signer whose key cannot be
// loaded, or is not the one recorded, is refused, and no new key is ever
// made in its place.
func (r *runner) loadSigner() (signed.Signer, error) {
	if r.signer != nil {
		return r.signer, nil
	}
	s, err := r.chooseSigner()
	if err != nil {
		return nil, err
	}
	r.signer = s
	return s, nil
}

func (r *runner) chooseSigner() (signed.Signer, error) {
	flag := r.env.Signer
	if !validSignerFlag(flag) {
		return nil, errSignerFlag
	}
	sg, err := r.reg.GetSigning()
	if err != nil {
		return nil, errSignerStorage
	}
	keys, err := r.dir.Sub(keysDir)
	if err != nil {
		return nil, errSignerStorage
	}
	kind := sg.SignerKind
	if kind == "" {
		pemThere, err := keyFileExists(keys, grantKeyFile)
		if err != nil {
			return nil, err
		}
		tpmThere, err := keyFileExists(keys, grantTPMFile)
		if err != nil {
			return nil, err
		}
		switch {
		case pemThere && tpmThere:
			return nil, errSignerBoth
		case pemThere:
			kind = signerKindFile
		case tpmThere:
			kind = signerKindTPM
		case flag != "":
			kind = flag
		default:
			kind = signerKindFile
		}
	}
	if kind != signerKindFile && kind != signerKindTPM {
		return nil, errSignerKind
	}
	if flag != "" && flag != kind {
		return nil, errSignerKindChanged
	}
	if kind == signerKindTPM {
		return r.loadTPMSigner(keys, sg)
	}
	return loadFileSigner(keys, r.reg, sg)
}

// keyFileExists reports whether a key file is there, refusing anything it
// cannot tell.
func keyFileExists(keys *state.Dir, name string) (bool, error) {
	_, err := os.Lstat(filepath.Join(keys.Path(), name))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, errSignerUnusable
}

// loadFileSigner returns the signer whose private key is in grantKeyFile,
// making it if nothing is recorded and the file does not exist.
func loadFileSigner(keys *state.Dir, reg *registry.Registry, sg registry.Signing) (signed.Signer, error) {
	pemBytes, rerr := keys.Read(grantKeyFile, maxKeyFile)
	missing := errors.Is(rerr, fs.ErrNotExist)
	if rerr != nil && !missing {
		return nil, errSignerUnusable
	}
	if missing {
		if sg.SignerKind != "" {
			return nil, errSignerMissing
		}
		var err error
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
	return s, recordSigner(reg, sg, signerKindFile, s.Public())
}

// loadTPMSigner returns the signer whose key is held by the TPM, through the
// key file grantTPMFile, making the key in the TPM if nothing is recorded and
// the file does not exist. The TPM is opened here and closed when the run
// ends.
func (r *runner) loadTPMSigner(keys *state.Dir, sg registry.Signing) (signed.Signer, error) {
	blob, rerr := keys.Read(grantTPMFile, signed.MaxTPMBlob)
	missing := errors.Is(rerr, fs.ErrNotExist)
	if rerr != nil && !missing {
		return nil, errSignerUnusable
	}
	if missing && sg.SignerKind != "" {
		return nil, errSignerMissing
	}
	path := r.env.TPM
	if path == "" {
		path = DefaultTPM
	}
	tpm, err := signed.OpenTPM(path)
	if err != nil {
		return nil, errTPMOpen
	}
	r.tpm = tpm
	if missing {
		blob, _, err = tpm.CreateKey()
		if err != nil {
			return nil, errTPMCreate
		}
		if err := keys.WriteOnce(grantTPMFile, blob); err != nil {
			return nil, errSignerStorage
		}
	}
	s, err := tpm.Signer(blob)
	switch {
	case errors.Is(err, signed.ErrTPM):
		return nil, errTPMOpen
	case err != nil:
		return nil, errSignerTPMLoad
	}
	return s, recordSigner(r.reg, sg, signerKindTPM, s.Public())
}

// recordSigner records the signer if nothing is recorded, and otherwise
// requires that pub is the recorded key.
func recordSigner(reg *registry.Registry, sg registry.Signing, kind string, pub signed.PublicKey) error {
	if sg.SignerKind == "" {
		if err := reg.SetSigner(kind, pub.String()); err != nil {
			return errSignerRecordBad
		}
		return nil
	}
	if sg.SignerKey != pub.String() {
		return errSignerDiffers
	}
	return nil
}

// closeTPM closes the TPM if the run opened it.
func (r *runner) closeTPM() {
	if r.tpm != nil {
		r.tpm.Close()
		r.tpm = nil
	}
}
