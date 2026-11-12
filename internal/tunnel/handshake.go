package tunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"

	"github.com/cmdruid/portalgun/internal/signed"
)

// errKeyLength is NewIdentity's refusal.
var errKeyLength = errors.New("tunnel: not an Ed25519 private key")

func newIdentity(key ed25519.PrivateKey) (*Identity, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errKeyLength
	}
	// A private key whose stored public half does not match its seed would
	// make a certificate that no handshake can prove.
	pub := ed25519.NewKeyFromSeed(key.Seed()).Public().(ed25519.PublicKey)
	if !pub.Equal(key.Public()) {
		return nil, errKeyLength
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial.Add(serial, big.NewInt(1)),
		Subject:      pkix.Name{CommonName: "portalgun tunnel"},
		// The validity is fixed rather than read from a clock: nobody
		// checks it, and a fixed span keeps NewIdentity free of the clock.
		NotBefore:   time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:    time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		return nil, err
	}
	pk, err := publicKeyOf(pub)
	if err != nil {
		return nil, err
	}
	return &Identity{key: key, cert: der, pub: pk}, nil
}

func publicKeyOf(pub ed25519.PublicKey) (signed.PublicKey, error) {
	return signed.ParsePublicKey(signed.Ed25519, signed.EncodeText(pub))
}

func (id *Identity) tlsCert() tls.Certificate {
	return tls.Certificate{Certificate: [][]byte{id.cert}, PrivateKey: id.key}
}

// redTLS is red's configuration: TLS 1.3 only, the tunnel's protocol only,
// and any certificate from blue, whose handshake signature the standard
// library still verifies against the certificate's key.
func redTLS(id *Identity) *tls.Config {
	cert := id.tlsCert()
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		NextProtos:             []string{Protocol},
		Certificates:           []tls.Certificate{cert},
		ClientAuth:             tls.RequireAnyClientCert,
		SessionTicketsDisabled: true,
		VerifyConnection:       checkState,
	}
}

// blueTLS is blue's configuration. InsecureSkipVerify skips only the chain
// and the name; the handshake signature is still verified.
func blueTLS(id *Identity, serverName string) *tls.Config {
	cert := id.tlsCert()
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		NextProtos:             []string{Protocol},
		ServerName:             serverName,
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &cert, nil
		},
		VerifyConnection: checkState,
	}
}

// checkState is the tunnel's requirement on a finished handshake. It runs
// inside the handshake, so a refusal sends an alert, and again after it.
func checkState(cs tls.ConnectionState) error {
	_, err := peerKey(cs)
	return err
}

func peerKey(cs tls.ConnectionState) (signed.PublicKey, error) {
	if cs.Version != tls.VersionTLS13 || cs.NegotiatedProtocol != Protocol || len(cs.PeerCertificates) == 0 {
		return signed.PublicKey{}, ErrHandshake
	}
	pub, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return signed.PublicKey{}, ErrHandshake
	}
	k, err := publicKeyOf(pub)
	if err != nil {
		return signed.PublicKey{}, ErrHandshake
	}
	return k, nil
}

// handshake runs the TLS handshake on tc and returns the key the other side
// proved. Its error wraps ErrHandshake, and the context's error if that is
// why it stopped; it never carries the TLS library's text, which can repeat
// what the other side offered.
func handshake(ctx context.Context, tc *tls.Conn) (signed.PublicKey, error) {
	if err := tc.HandshakeContext(ctx); err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return signed.PublicKey{}, fmt.Errorf("%w: %w", ErrHandshake, cerr)
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return signed.PublicKey{}, fmt.Errorf("%w: %w", ErrHandshake, context.DeadlineExceeded)
		}
		return signed.PublicKey{}, ErrHandshake
	}
	return peerKey(tc.ConnectionState())
}
