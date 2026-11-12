//go:build !linux

package signed

// TPM is a connection to a TPM. Only Linux is supported; elsewhere OpenTPM
// refuses with ErrTPM.
type TPM struct{}

// OpenTPM returns ErrTPM: a TPM is supported only on Linux.
func OpenTPM(path string) (*TPM, error) { return nil, ErrTPM }

// Close does nothing.
func (m *TPM) Close() error { return nil }

// CreateKey returns ErrTPM.
func (m *TPM) CreateKey() ([]byte, PublicKey, error) { return nil, PublicKey{}, ErrTPM }

// Signer returns ErrTPM.
func (m *TPM) Signer(blob []byte) (Signer, error) { return nil, ErrTPM }
