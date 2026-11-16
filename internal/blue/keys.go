package blue

import (
	"bytes"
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
	accountKeyFile  = "account.pem"
	maxKeyFile      = 4096
	pemPrivateBlock = "PRIVATE KEY"
	// wildcardKeyFile is the key of the second certificate account, the
	// one the wildcard's certificate may be issued under (SetupWildcard).
	wildcardKeyFile = "wildcard-account.pem"
)

var (
	errKeyFile = errors.New("blue: a key file is not a private key of the kind expected")
	errKeyPair = errors.New("blue: only some of the key files exist")
)

// privateKeys are a machine's private keys.
type privateKeys struct {
	portal ed25519.PrivateKey
	cert   *ecdsa.PrivateKey
	// account is the certificate account key, or nil for a state directory
	// made by Init alone, before Setup opened an account. accountPEM is its
	// file as written.
	account    *ecdsa.PrivateKey
	accountPEM []byte
	// accountAddress is the first account's address as Setup recorded it,
	// or "" if none is recorded or its record cannot be read: it is only
	// compared with a grant's wildcard issuer.
	accountAddress string
	// wildcard is the second certificate account, or nil if SetupWildcard
	// has not opened one.
	wildcard *secondAccount
}

// secondAccount is the second certificate account: its key, as parsed and
// as written, and its record.
type secondAccount struct {
	key *ecdsa.PrivateKey
	pem []byte
	rec wildcardAccountJSON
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
		// Neither of the two exists. An account key without them would be
		// a pairing half gone: making new ones would pair them with an
		// account the admin may already have registered.
		if _, err := readKey(kd, accountKeyFile); !errors.Is(err, fs.ErrNotExist) {
			if err != nil {
				return Keys{}, err
			}
			return Keys{}, errKeyPair
		}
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

// loadPrivate returns the machine's private keys and both of its certificate
// accounts. The second account's key without its record, or its record
// without its key, is refused (ErrWildcardHalf): blue never runs with half
// of it.
func loadPrivate(dir *state.Dir) (*privateKeys, error) {
	priv, err := loadPrivateBase(dir)
	if err != nil {
		return nil, err
	}
	if priv.wildcard, err = loadSecondAccount(dir); err != nil {
		return nil, err
	}
	return priv, nil
}

// loadSecondAccount returns the second certificate account, or nil if there
// is none. Its key and its record go together: either without the other is
// ErrWildcardHalf.
func loadSecondAccount(dir *state.Dir) (*secondAccount, error) {
	kd, err := dir.Sub(keysDir)
	if err != nil {
		return nil, err
	}
	wk, kerr := readKey(kd, wildcardKeyFile)
	rec, err := readWildcardRecord(dir)
	if err != nil {
		return nil, err
	}
	switch {
	case errors.Is(kerr, fs.ErrNotExist) && rec == nil:
		return nil, nil
	case errors.Is(kerr, fs.ErrNotExist) || (kerr == nil && rec == nil):
		return nil, ErrWildcardHalf
	case kerr != nil:
		return nil, kerr
	}
	key, err := parseAccountKey(wk)
	if err != nil {
		return nil, err
	}
	return &secondAccount{key: key, pem: wk, rec: *rec}, nil
}

// initWildcardKey returns the second account's key, making it first if there
// is none. It is a key of its own, never the first account's (first): a file
// holding the first account's key is refused. A missing key is made only
// while no second account is recorded: once one is, a new key would quietly
// leave the account the admin registered.
func initWildcardKey(dir *state.Dir, first []byte) (*ecdsa.PrivateKey, error) {
	kd, err := dir.Sub(keysDir)
	if err != nil {
		return nil, err
	}
	wk, err := readKey(kd, wildcardKeyFile)
	if err == nil {
		if bytes.Equal(wk, first) {
			return nil, errKeyFile
		}
		return parseAccountKey(wk)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if rec, err := readWildcardRecord(dir); err != nil {
		return nil, err
	} else if rec != nil {
		return nil, ErrWildcardHalf
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	if wk, err = encodeKey(key); err != nil {
		return nil, err
	}
	if err := kd.WriteOnce(wildcardKeyFile, wk); err != nil {
		return nil, err
	}
	return parseAccountKey(wk)
}

// loadPrivateBase is loadPrivate without the second account.
func loadPrivateBase(dir *state.Dir) (*privateKeys, error) {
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
	priv, err := parsePrivate(pk, ck)
	if err != nil {
		return nil, err
	}
	ak, err := readKey(kd, accountKeyFile)
	switch {
	case err == nil:
		if priv.account, err = parseAccountKey(ak); err != nil {
			return nil, err
		}
		priv.accountPEM = ak
		if rec, err := readAccountRecord(dir); err == nil && rec != nil {
			priv.accountAddress = rec.Account
		}
	case errors.Is(err, fs.ErrNotExist):
		// Init alone made this directory, or Setup stopped before making
		// the account key. If Setup had recorded an account, its key must
		// be here: blue never quietly runs without it.
		if has, err := hasAccountRecord(dir); err != nil {
			return nil, err
		} else if has {
			return nil, errKeyPair
		}
	default:
		return nil, err
	}
	return priv, nil
}

// initAccountKey returns the certificate account key in dir's keys, making
// it first if there is none. The machine key and the certificate key must
// exist already (Init). A missing account key is made only while no account
// has been recorded: once Setup has recorded one, a new key would quietly
// leave the account the admin registered.
func initAccountKey(dir *state.Dir) (*ecdsa.PrivateKey, error) {
	kd, err := dir.Sub(keysDir)
	if err != nil {
		return nil, err
	}
	ak, err := readKey(kd, accountKeyFile)
	if err == nil {
		return parseAccountKey(ak)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if has, err := hasAccountRecord(dir); err != nil {
		return nil, err
	} else if has {
		return nil, errKeyPair
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	ak, err = encodeKey(key)
	if err != nil {
		return nil, err
	}
	if err := kd.WriteOnce(accountKeyFile, ak); err != nil {
		return nil, err
	}
	return parseAccountKey(ak)
}

func parseAccountKey(b []byte) (*ecdsa.PrivateKey, error) {
	k, err := decodeKey(b)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errKeyFile
	}
	return ec, nil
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
