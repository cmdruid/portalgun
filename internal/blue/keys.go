package blue

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"

	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
)

// The key files, in the state directory's "keys" sub-directory. Each is
// written once, as a PKCS #8 private key in one PEM block.
const (
	keysDir         = "keys"
	portalKeyFile   = "portal.pem"
	certKeyFile     = "certificate.pem"
	maxKeyFile      = 4096
	pemPrivateBlock = "PRIVATE KEY"
)

var (
	errKeyFile = errors.New("blue: a key file is not a private key of the kind expected")
	errKeyPair = errors.New("blue: only one of the two key files exists")
)

// privateKeys are a portal's private keys.
type privateKeys struct {
	portal ed25519.PrivateKey
	cert   *ecdsa.PrivateKey
}

func initKeys(dir *state.Dir) (Keys, error) {
	if dir == nil {
		return Keys{}, errNoState
	}
	kd, err := dir.Sub(keysDir)
	if err != nil {
		return Keys{}, err
	}
	pk, perr := readKey(kd, portalKeyFile)
	ck, cerr := readKey(kd, certKeyFile)
	switch {
	case perr == nil && cerr == nil:
		return keysFromPEM(pk, ck)
	case errors.Is(perr, fs.ErrNotExist) && errors.Is(cerr, fs.ErrNotExist):
	case errors.Is(perr, fs.ErrNotExist) || errors.Is(cerr, fs.ErrNotExist):
		// A crash between the two writes, or a file removed by hand. Making
		// the missing one now would quietly pair a new key with an old one
		// that the admin may already have registered, so refuse.
		return Keys{}, errKeyPair
	case perr != nil:
		return Keys{}, perr
	default:
		return Keys{}, cerr
	}

	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Keys{}, err
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Keys{}, err
	}
	pk, err = encodeKey(edKey)
	if err != nil {
		return Keys{}, err
	}
	ck, err = encodeKey(ecKey)
	if err != nil {
		return Keys{}, err
	}
	if err := kd.WriteOnce(portalKeyFile, pk); err != nil {
		return Keys{}, err
	}
	if err := kd.WriteOnce(certKeyFile, ck); err != nil {
		return Keys{}, err
	}
	return keysFromPEM(pk, ck)
}

func loadKeys(dir *state.Dir) (Keys, error) {
	priv, err := loadPrivate(dir)
	if err != nil {
		return Keys{}, err
	}
	return priv.public()
}

func loadPrivate(dir *state.Dir) (*privateKeys, error) {
	if dir == nil {
		return nil, errNoState
	}
	kd, err := dir.Sub(keysDir)
	if err != nil {
		return nil, err
	}
	pk, err := readKey(kd, portalKeyFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoKeys
	}
	if err != nil {
		return nil, err
	}
	ck, err := readKey(kd, certKeyFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoKeys
	}
	if err != nil {
		return nil, err
	}
	return parsePrivate(pk, ck)
}

func readKey(kd *state.Dir, name string) ([]byte, error) {
	return kd.Read(name, maxKeyFile)
}

func encodeKey(key any) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemPrivateBlock, Bytes: der}), nil
}

func decodeKey(b []byte) (any, error) {
	block, rest := pem.Decode(b)
	if block == nil || len(rest) != 0 || block.Type != pemPrivateBlock || len(block.Headers) != 0 {
		return nil, errKeyFile
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errKeyFile
	}
	return k, nil
}

func parsePrivate(portalPEM, certPEM []byte) (*privateKeys, error) {
	pk, err := decodeKey(portalPEM)
	if err != nil {
		return nil, err
	}
	ed, ok := pk.(ed25519.PrivateKey)
	if !ok {
		return nil, errKeyFile
	}
	ck, err := decodeKey(certPEM)
	if err != nil {
		return nil, err
	}
	ec, ok := ck.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errKeyFile
	}
	return &privateKeys{portal: ed, cert: ec}, nil
}

func keysFromPEM(portalPEM, certPEM []byte) (Keys, error) {
	priv, err := parsePrivate(portalPEM, certPEM)
	if err != nil {
		return Keys{}, err
	}
	return priv.public()
}

func (k *privateKeys) public() (Keys, error) {
	pub, err := signed.ParsePublicKey(signed.Ed25519, signed.EncodeText(k.portal.Public().(ed25519.PublicKey)))
	if err != nil {
		return Keys{}, err
	}
	fp, err := fingerprint(&k.cert.PublicKey)
	if err != nil {
		return Keys{}, err
	}
	return Keys{Portal: pub, CertificateKeyFingerprint: fp}, nil
}

// fingerprint is the SHA-256 of a public key's SubjectPublicKeyInfo DER, as
// base64url without padding.
func fingerprint(pub any) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return signed.EncodeText(sum[:]), nil
}
