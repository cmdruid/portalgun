package red

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
	statedir "github.com/cmdruid/portalgun/internal/state"
)

// The files of red's state directory.
const (
	keysDir       = "keys"
	tunnelKeyFile = "tunnel.pem"
	configFile    = "config.json"
	pushedFile    = "pushed"
	pushedPrev    = "pushed.prev"
	maxSmallFile  = 4096
	pemPrivate    = "PRIVATE KEY"
)

var (
	// ErrInitConflict is returned by Init for a state directory already
	// initialised with another zone or another admin key.
	ErrInitConflict = errors.New("red: the state directory was initialised with another zone or admin key")
	// ErrNotInitialised is returned by RunService for a state directory
	// that Init has not prepared, or whose files are not in the form Init
	// writes.
	ErrNotInitialised = errors.New("red: the state directory is not initialised")
)

// storedConfig is config.json: the zone and the admin's public key, written
// once.
type storedConfig struct {
	Zone     string `json:"zone"`
	AdminKey string `json:"admin_key"`
}

func (c *storedConfig) marshal() ([]byte, error) { return json.Marshal(c) }

// readConfig returns the config in dir, or an error wrapping fs.ErrNotExist
// if there is none. It accepts only the bytes marshal writes.
func readConfig(dir *statedir.Dir) (*storedConfig, names.Name, signed.PublicKey, error) {
	b, err := dir.Read(configFile, maxSmallFile)
	if err != nil {
		return nil, names.Name{}, signed.PublicKey{}, err
	}
	var c storedConfig
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil {
		return nil, names.Name{}, signed.PublicKey{}, ErrNotInitialised
	}
	again, err := c.marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, names.Name{}, signed.PublicKey{}, ErrNotInitialised
	}
	zone, err := names.Parse(c.Zone)
	if err != nil {
		return nil, names.Name{}, signed.PublicKey{}, ErrNotInitialised
	}
	admin, err := signed.ParsePublicKey(signed.ECDSAP256, c.AdminKey)
	if err != nil {
		return nil, names.Name{}, signed.PublicKey{}, ErrNotInitialised
	}
	return &c, zone, admin, nil
}

func readTunnelKey(kd *statedir.Dir) (ed25519.PrivateKey, error) {
	b, err := kd.Read(tunnelKeyFile, maxSmallFile)
	if err != nil {
		return nil, err
	}
	return decodeTunnelKey(b)
}

func decodeTunnelKey(b []byte) (ed25519.PrivateKey, error) {
	block, rest := pem.Decode(b)
	if block == nil || len(rest) != 0 || block.Type != pemPrivate || len(block.Headers) != 0 {
		return nil, ErrNotInitialised
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, ErrNotInitialised
	}
	ed, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, ErrNotInitialised
	}
	return ed, nil
}

func publicOf(key ed25519.PrivateKey) (signed.PublicKey, error) {
	return signed.ParsePublicKey(signed.Ed25519, signed.EncodeText(key.Public().(ed25519.PublicKey)))
}

// Init prepares red's state directory: it makes red's tunnel key, an Ed25519
// key written once as a PKCS #8 private key in one PEM block in the "keys"
// sub-directory, and writes once the file "config.json" holding the zone and
// the admin's public key (an ECDSA P-256 key). It returns the tunnel key's
// public half, which the admin signs into the tunnel statement.
//
// Run again with the same zone and admin key, Init changes nothing and
// returns the same public key. With another zone or another admin key it
// refuses with ErrInitConflict and changes nothing. A directory with a
// config but no key, or whose files are not in the form Init writes, gives
// ErrNotInitialised. adminKey must be of the ECDSA P-256 kind.
func Init(dir *statedir.Dir, zone names.Name, adminKey signed.PublicKey) (signed.PublicKey, error) {
	if dir == nil || zone.IsZero() || adminKey.Algorithm() != signed.ECDSAP256 {
		return signed.PublicKey{}, errors.New("red: init needs a state directory, a zone and an admin key")
	}
	want := &storedConfig{Zone: zone.String(), AdminKey: adminKey.String()}
	kd, err := dir.Sub(keysDir)
	if err != nil {
		return signed.PublicKey{}, err
	}

	have, haveZone, haveAdmin, err := readConfig(dir)
	configExists := err == nil
	switch {
	case configExists:
		if haveZone != zone || haveAdmin != adminKey || have.Zone != want.Zone {
			return signed.PublicKey{}, ErrInitConflict
		}
	case !errors.Is(err, fs.ErrNotExist):
		return signed.PublicKey{}, err
	}

	key, err := readTunnelKey(kd)
	switch {
	case err == nil:
	case errors.Is(err, fs.ErrNotExist) && !configExists:
		// Fresh, or a crash between the two writes: the key comes first, so
		// a key with no config is red's own and is kept.
		_, key, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return signed.PublicKey{}, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return signed.PublicKey{}, err
		}
		if err := kd.WriteOnce(tunnelKeyFile, pem.EncodeToMemory(&pem.Block{Type: pemPrivate, Bytes: der})); err != nil {
			return signed.PublicKey{}, err
		}
	case errors.Is(err, fs.ErrNotExist):
		return signed.PublicKey{}, ErrNotInitialised
	default:
		return signed.PublicKey{}, err
	}

	if !configExists {
		b, err := want.marshal()
		if err != nil {
			return signed.PublicKey{}, err
		}
		if err := dir.WriteOnce(configFile, b); err != nil {
			return signed.PublicKey{}, err
		}
	}
	// The sub-directory of the status records is made here too, so that the
	// service finds it whatever else happens to the state directory.
	if _, err := dir.Sub(statusDirName); err != nil {
		return signed.PublicKey{}, err
	}
	return publicOf(key)
}
