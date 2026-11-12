//go:build linux

package signed

import (
	"math/big"
	"os"
	"sync"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"
)

// TPM is a connection to a TPM, through which the admin's grant key is made
// and used (SPEC §12). The key never leaves the TPM: what is kept on disk is
// a key file that only this TPM can load. Nothing is left in the TPM: every
// command that needs the key derives the storage primary key again, loads
// the key under it, and flushes both before it returns.
//
// A TPM is safe for use by several goroutines; its commands run one at a
// time.
type TPM struct {
	mu sync.Mutex
	t  transport.TPMCloser // nil once closed
}

// OpenTPM opens the TPM at path: a TPM device such as /dev/tpmrm0, or the
// Unix socket of a software TPM, chosen by what the path is. Anything else,
// or a path that cannot be opened, is ErrTPM.
func OpenTPM(path string) (*TPM, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, ErrTPM
	}
	var t transport.TPMCloser
	switch {
	case fi.Mode()&os.ModeDevice != 0:
		t, err = linuxtpm.Open(path)
	case fi.Mode()&os.ModeSocket != 0:
		t, err = linuxudstpm.Open(path)
	default:
		return nil, ErrTPM
	}
	if err != nil {
		return nil, ErrTPM
	}
	return &TPM{t: t}, nil
}

// Close closes the connection. A signer made from it fails afterwards.
func (m *TPM) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.t == nil {
		return nil
	}
	err := m.t.Close()
	m.t = nil
	if err != nil {
		return ErrTPM
	}
	return nil
}

// noAuth is the authorization of the owner hierarchy and of the key: the
// empty password. See keyTemplate.
func noAuth() tpm2.Session { return tpm2.PasswordAuth(nil) }

// flush flushes a transient handle; there is nothing to do if it fails.
func flush(t transport.TPM, h tpm2.TPMHandle) {
	_, _ = tpm2.FlushContext{FlushHandle: h}.Execute(t)
}

// primary derives the storage primary key from the owner hierarchy. The
// caller flushes it.
func primary(t transport.TPM) (*tpm2.CreatePrimaryResponse, error) {
	rsp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: noAuth()},
		InPublic:      tpm2.New2B(srkTemplate()),
	}.Execute(t)
	if err != nil {
		return nil, ErrTPM
	}
	return rsp, nil
}

// CreateKey makes a new ECDSA P-256 signing key in the TPM under the storage
// primary key, and returns the key file that lets this TPM, and no other,
// use it again, with its public key. Nothing is left loaded in the TPM.
func (m *TPM) CreateKey() (blob []byte, pub PublicKey, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.t == nil {
		return nil, PublicKey{}, ErrTPM
	}
	p, err := primary(m.t)
	if err != nil {
		return nil, PublicKey{}, err
	}
	defer flush(m.t, p.ObjectHandle)
	rsp, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{Handle: p.ObjectHandle, Name: p.Name, Auth: noAuth()},
		InPublic:     tpm2.New2B(keyTemplate()),
	}.Execute(m.t)
	if err != nil {
		return nil, PublicKey{}, ErrTPM
	}
	blob = encodeTPMBlob(rsp.OutPublic.Bytes(), rsp.OutPrivate.Buffer)
	k, err := parseTPMBlob(blob)
	if err != nil {
		return nil, PublicKey{}, ErrTPM
	}
	return blob, k.pub, nil
}

// load loads the key under a freshly derived primary and returns its handle
// and a function that flushes both. The caller holds m.mu.
func (m *TPM) load(k tpmKey) (tpm2.NamedHandle, func(), error) {
	if m.t == nil {
		return tpm2.NamedHandle{}, nil, ErrTPM
	}
	p, err := primary(m.t)
	if err != nil {
		return tpm2.NamedHandle{}, nil, err
	}
	rsp, err := tpm2.Load{
		ParentHandle: tpm2.AuthHandle{Handle: p.ObjectHandle, Name: p.Name, Auth: noAuth()},
		InPrivate:    tpm2.TPM2BPrivate{Buffer: k.private},
		InPublic:     tpm2.BytesAs2B[tpm2.TPMTPublic](k.public),
	}.Execute(m.t)
	if err != nil {
		flush(m.t, p.ObjectHandle)
		return tpm2.NamedHandle{}, nil, ErrTPMKey
	}
	t := m.t
	done := func() {
		flush(t, rsp.ObjectHandle)
		flush(t, p.ObjectHandle)
	}
	return tpm2.NamedHandle{Handle: rsp.ObjectHandle, Name: rsp.Name}, done, nil
}

// Signer loads the key in blob and returns a Signer that signs with it
// through this TPM. It refuses, with ErrTPMKey, a key file that is not in
// its one form, a key that is not an ECDSA P-256 signing key with exactly
// the attributes CreateKey gives, and a key this TPM cannot load (one made
// by another TPM, or altered). It returns ErrTPM if the TPM cannot be
// reached.
func (m *TPM) Signer(blob []byte) (Signer, error) {
	k, err := parseTPMBlob(blob)
	if err != nil {
		return nil, ErrTPMKey
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	h, done, err := m.load(k)
	if err != nil {
		return nil, err
	}
	defer done()
	rp, err := tpm2.ReadPublic{ObjectHandle: h.Handle}.Execute(m.t)
	if err != nil {
		return nil, ErrTPM
	}
	got, err := checkKeyPublic(rp.OutPublic.Bytes())
	if err != nil || got != k.pub {
		return nil, ErrTPMKey
	}
	raw, ok := decodeOneSpelling(k.pub.raw)
	if !ok {
		return nil, ErrTPMKey
	}
	return &tpmSigner{tpm: m, key: k, pubBytes: raw}, nil
}

type tpmSigner struct {
	tpm      *TPM
	key      tpmKey
	pubBytes []byte
}

func (s *tpmSigner) Public() PublicKey { return s.key.pub }

// Sign has the TPM sign the SHA-256 digest of message, writes the signature
// in canonical form, and checks it with the public key before returning it.
func (s *tpmSigner) Sign(message []byte) ([]byte, error) {
	m := s.tpm
	m.mu.Lock()
	defer m.mu.Unlock()
	h, done, err := m.load(s.key)
	if err != nil {
		return nil, err
	}
	defer done()
	rsp, err := tpm2.Sign{
		KeyHandle: tpm2.AuthHandle{Handle: h.Handle, Name: h.Name, Auth: noAuth()},
		Digest:    tpm2.TPM2BDigest{Buffer: digest(message)},
		InScheme:  tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		Validation: tpm2.TPMTTKHashCheck{
			Tag:       tpm2.TPMSTHashCheck,
			Hierarchy: tpm2.TPMRHNull,
		},
	}.Execute(m.t)
	if err != nil {
		return nil, ErrTPM
	}
	if rsp.Signature.SigAlg != tpm2.TPMAlgECDSA {
		return nil, ErrSignature
	}
	e, err := rsp.Signature.Signature.ECDSA()
	if err != nil || e.Hash != tpm2.TPMAlgSHA256 || len(e.SignatureR.Buffer) > 32 || len(e.SignatureS.Buffer) > 32 {
		return nil, ErrSignature
	}
	sig, err := canonicalECDSA(new(big.Int).SetBytes(e.SignatureR.Buffer), new(big.Int).SetBytes(e.SignatureS.Buffer))
	if err != nil {
		return nil, ErrSignature
	}
	if err := verifyECDSA(s.pubBytes, message, sig); err != nil {
		return nil, ErrSignature
	}
	return sig, nil
}
