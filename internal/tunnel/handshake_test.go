package tunnel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/signed"
)

func mustAddrPort(t testing.TB, s string) netip.AddrPort {
	t.Helper()
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		t.Fatal(err)
	}
	return ap
}

func tlsServer(c net.Conn, id *Identity) *tls.Conn { return tls.Server(c, redTLS(id)) }

// tlsClient is blue's TLS end as Dial sets it up, changed by mod.
func tlsClient(c net.Conn, id *Identity, mod func(*tls.Config)) *tls.Conn {
	cfg := blueTLS(id, tunnelName)
	if mod != nil {
		mod(cfg)
	}
	return tls.Client(c, cfg)
}

// ecdsaCert is a self-made certificate with a P-256 key: a key of the wrong
// kind for the tunnel.
func ecdsaCert(t testing.TB) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<35, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// acceptWith runs red's Accept against a client set up by hand.
func acceptWith(t *testing.T, client func(net.Conn) error, known func(signed.PublicKey) bool) error {
	t.Helper()
	c, s := tcpPair(t)
	redID := newID(t)
	if known == nil {
		known = func(signed.PublicKey) bool { return true }
	}
	errc := make(chan error, 1)
	go func() {
		r, err := Accept(context.Background(), s, redID, testStatement, known, fastConfig())
		if r != nil {
			r.Close()
		}
		errc <- err
	}()
	_ = client(c)
	c.Close()
	return <-errc
}

// dialWith runs blue's Dial against a server set up by hand.
func dialWith(t *testing.T, cfg Config, server func(net.Conn) error) error {
	t.Helper()
	c, s := tcpPair(t)
	go func() {
		_ = server(s)
		s.Close()
	}()
	b, err := Dial(context.Background(), c, tunnelName, newID(t), []int{1}, func([]byte, signed.PublicKey) error { return nil }, cfg)
	if b != nil {
		b.Close()
	}
	return err
}

func TestHandshakeRefusals(t *testing.T) {
	blueID := newID(t)
	redID := newID(t)
	tests := []struct {
		name   string
		client func(net.Conn) error // against red's Accept
		server func(net.Conn) error // against blue's Dial
	}{
		// Proves SPEC §10: the tunnel handshake is TLS 1.3 only (red refuses TLS 1.2).
		{name: "blue offers TLS 1.2", client: func(c net.Conn) error {
			return tlsClient(c, blueID, func(cfg *tls.Config) { cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 }).Handshake()
		}},
		// Proves SPEC §10: the tunnel handshake is TLS 1.3 only (blue refuses TLS 1.2).
		{name: "red offers TLS 1.2", server: func(c net.Conn) error {
			cfg := redTLS(redID)
			cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
			return tls.Server(c, cfg).Handshake()
		}},
		// Proves SPEC §10: red tells a tunnel by its protocol name; another protocol is refused.
		{name: "blue asks for another protocol", client: func(c net.Conn) error {
			return tlsClient(c, blueID, func(cfg *tls.Config) { cfg.NextProtos = []string{"h2"} }).Handshake()
		}},
		// Proves SPEC §10: a tunnel handshake without the protocol name is refused.
		{name: "blue asks for no protocol", client: func(c net.Conn) error {
			return tlsClient(c, blueID, func(cfg *tls.Config) { cfg.NextProtos = nil }).Handshake()
		}},
		// Proves SPEC §10: blue requires red to answer with the tunnel's protocol.
		{name: "red answers with no protocol", server: func(c net.Conn) error {
			cfg := redTLS(redID)
			cfg.NextProtos = nil
			cfg.VerifyConnection = nil
			return tls.Server(c, cfg).Handshake()
		}},
		// Proves SPEC §10: blue must present a certificate carrying its machine key.
		{name: "blue presents no certificate", client: func(c net.Conn) error {
			return tlsClient(c, blueID, func(cfg *tls.Config) {
				cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &tls.Certificate{}, nil }
			}).Handshake()
		}},
		// Proves SPEC §10: blue's certificate must carry an Ed25519 key.
		{name: "blue presents an ECDSA certificate", client: func(c net.Conn) error {
			cert := ecdsaCert(t)
			return tlsClient(c, blueID, func(cfg *tls.Config) {
				cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil }
			}).Handshake()
		}},
		// Proves SPEC §10: red's certificate must carry an Ed25519 key.
		{name: "red presents an ECDSA certificate", server: func(c net.Conn) error {
			cfg := redTLS(redID)
			cfg.Certificates = []tls.Certificate{ecdsaCert(t)}
			cfg.VerifyConnection = nil
			return tls.Server(c, cfg).Handshake()
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.client != nil {
				err = acceptWith(t, tc.client, nil)
			} else {
				err = dialWith(t, fastConfig(), tc.server)
			}
			if !errors.Is(err, ErrHandshake) {
				t.Fatalf("got %v, want ErrHandshake", err)
			}
		})
	}
}

// Proves SPEC §10: each key is proved inside the handshake; a certificate
// presented without its private key fails the handshake, at red and at blue.
func TestProofOfPossession(t *testing.T) {
	blueID, redID, other := newID(t), newID(t), newID(t)
	stolen := func(victim, holder *Identity) tls.Certificate {
		// victim's certificate, signed for in the handshake by holder's key.
		return tls.Certificate{Certificate: [][]byte{victim.cert}, PrivateKey: holder.key}
	}
	t.Run("at red", func(t *testing.T) {
		var asked atomic.Bool
		err := acceptWith(t, func(c net.Conn) error {
			cert := stolen(blueID, other)
			return tlsClient(c, other, func(cfg *tls.Config) {
				cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil }
			}).Handshake()
		}, func(signed.PublicKey) bool { asked.Store(true); return true })
		if !errors.Is(err, ErrHandshake) {
			t.Fatalf("got %v, want ErrHandshake", err)
		}
		if asked.Load() {
			t.Fatal("red looked up a key that was not proved")
		}
	})
	t.Run("at blue", func(t *testing.T) {
		err := dialWith(t, fastConfig(), func(c net.Conn) error {
			cfg := redTLS(other)
			cfg.Certificates = []tls.Certificate{stolen(redID, other)}
			return tls.Server(c, cfg).Handshake()
		})
		if !errors.Is(err, ErrHandshake) {
			t.Fatalf("got %v, want ErrHandshake", err)
		}
	})
}

// Proves SPEC §10: red closes the connection to a machine whose key is in no
// grant, and sends it nothing after the handshake.
func TestUnknownPortal(t *testing.T) {
	blueID := newID(t)
	var after []byte
	var readErr error
	err := acceptWith(t, func(c net.Conn) error {
		tc := tlsClient(c, blueID, nil)
		if err := tc.Handshake(); err != nil {
			return err
		}
		after, readErr = io.ReadAll(tc)
		return nil
	}, func(signed.PublicKey) bool { return false })
	if !errors.Is(err, ErrUnknownPortal) {
		t.Fatalf("got %v, want ErrUnknownPortal", err)
	}
	if len(after) != 0 {
		t.Fatalf("red sent %d bytes to an unknown machine", len(after))
	}
	_ = readErr
}

// Proves SPEC §10: red and blue each learn the key the other proved.
func TestKeysLearned(t *testing.T) {
	p := newPair(t, pairOpts{cfg: fastConfig()})
	if p.red.PortalKey() != p.blueID.Public() {
		t.Fatal("red learned the wrong machine key")
	}
	if p.blue.RedKey() != p.redID.Public() {
		t.Fatal("blue learned the wrong red key")
	}
	if !bytes.Equal(p.blue.Statement(), testStatement) {
		t.Fatal("Statement is not the envelope red sent")
	}
}

// Proves SPEC §10: blue hands verify exactly the statement envelope red sent
// and exactly the key red proved in this handshake.
func TestVerifyGetsEnvelopeAndKey(t *testing.T) {
	stmt := []byte(`{"payload":"YWJj","signature":"ZGVm","x":[1,2,{"y":"é"}]}`)
	var gotStmt []byte
	var gotKey signed.PublicKey
	p := newPair(t, pairOpts{cfg: fastConfig(), statement: stmt, verify: func(s []byte, k signed.PublicKey) error {
		gotStmt, gotKey = append([]byte(nil), s...), k
		return nil
	}})
	if !bytes.Equal(gotStmt, stmt) {
		t.Fatalf("verify got %q", gotStmt)
	}
	if gotKey != p.redID.Public() {
		t.Fatal("verify got a key other than the one red proved")
	}
}

// Proves SPEC §10: if verify refuses the statement, Dial fails with
// ErrStatement wrapping verify's error, and closes the connection.
func TestVerifyRefuses(t *testing.T) {
	c, s := tcpPair(t)
	redID, blueID := newID(t), newID(t)
	go func() {
		r, err := Accept(context.Background(), s, redID, testStatement, func(signed.PublicKey) bool { return true }, fastConfig())
		if err == nil {
			<-r.Done()
		}
	}()
	refusal := errors.New("statement names another key")
	b, err := Dial(context.Background(), c, tunnelName, blueID, []int{1}, func([]byte, signed.PublicKey) error { return refusal }, fastConfig())
	if b != nil || !errors.Is(err, ErrStatement) || !errors.Is(err, refusal) {
		t.Fatalf("got %v, %v", b, err)
	}
	if _, err := c.Write([]byte("x")); err == nil {
		if _, err := c.Write([]byte("x")); err == nil {
			t.Fatal("connection still open after refusal")
		}
	}
}

// Proves SPEC §10: the first thing red sends must be its statement; anything
// else first, or nothing in time, fails Dial with ErrStatement.
func TestStatementFirst(t *testing.T) {
	grant, _ := EncodeMessage(Message{Type: TypeGrant, Envelope: testStatement})
	tests := []struct {
		name  string
		write [][]byte // raw frames written after the handshake
	}{
		{"a grant first", [][]byte{dataFrame(1, flSYN, frame(grant))}},
		{"a browser line first", [][]byte{dataFrame(1, flSYN, []byte("203.0.113.7:51234\n"))}},
		{"a length above the limit", [][]byte{dataFrame(1, flSYN, []byte{0, 0x10, 0, 0})}},
		{"nothing at all", nil},
		{"a stream with nothing on it", [][]byte{frameHdr(frWindow, flSYN, 1, 0)}},
		{"half a statement", [][]byte{dataFrame(1, flSYN, frame([]byte(`{"type":"statement"`))[:12])}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := fastConfig()
			cfg.HandshakeTimeout = 300 * time.Millisecond
			c, s := tcpPair(t)
			redID := newID(t)
			go func() {
				tc2 := tlsServer(s, redID)
				if tc2.Handshake() != nil {
					return
				}
				for _, w := range tc.write {
					tc2.Write(w)
				}
				io.Copy(io.Discard, tc2)
			}()
			var called atomic.Bool
			start := time.Now()
			b, err := Dial(context.Background(), c, tunnelName, newID(t), []int{1}, func([]byte, signed.PublicKey) error { called.Store(true); return nil }, cfg)
			if b != nil || !errors.Is(err, ErrStatement) {
				t.Fatalf("got %v, %v; want ErrStatement", b, err)
			}
			if called.Load() {
				t.Fatal("verify was called")
			}
			if time.Since(start) > 5*cfg.HandshakeTimeout {
				t.Fatalf("Dial took %v", time.Since(start))
			}
		})
	}
}

// Proves SPEC §10: until verify has returned, blue acts on nothing else from
// red: no other message is read and no browser stream is accepted.
func TestNothingBeforeVerify(t *testing.T) {
	c, s := tcpPair(t)
	redID, blueID := newID(t), newID(t)
	body, _ := EncodeMessage(Message{Type: TypeStatement, Envelope: testStatement})
	grant, _ := EncodeMessage(Message{Type: TypeGrant, Envelope: []byte(`{"g":1}`)})
	release := make(chan struct{})
	inVerify := make(chan struct{})
	var red *tls.Conn
	var early atomic.Bool
	go func() {
		red = tlsServer(s, redID)
		if red.Handshake() != nil {
			return
		}
		// Statement, a grant behind it, and a browser stream, all at once.
		var w bytes.Buffer
		w.Write(dataFrame(1, flSYN, frame(body)))
		w.Write(dataFrame(1, 0, frame(grant)))
		w.Write(dataFrame(3, flSYN, []byte("203.0.113.7:51234\nhello")))
		red.Write(w.Bytes())
		readFrames(red, func(typ byte, flags uint16, id, length uint32) {
			if id == 3 && !isClosed(release) {
				early.Store(true)
			}
		})
	}()
	type res struct {
		b   *Blue
		err error
	}
	ch := make(chan res, 1)
	var b *Blue
	go func() {
		b, err := Dial(context.Background(), c, tunnelName, blueID, []int{1}, func([]byte, signed.PublicKey) error {
			close(inVerify)
			<-release
			return nil
		}, fastConfig())
		ch <- res{b, err}
	}()
	<-inVerify
	// While verify runs, the grant and the stream are on the wire but blue
	// has taken neither: no session exists for them to reach.
	select {
	case r := <-ch:
		t.Fatalf("Dial returned before verify did: %v", r.err)
	default:
	}
	if early.Load() {
		t.Fatal("blue answered the browser stream before verify returned")
	}
	close(release)
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	b = r.b
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	m, err := b.Receive(ctx)
	if err != nil || m.Type != TypeGrant {
		t.Fatalf("after verify: %v %v", m.Type, err)
	}
	conn, ap, err := b.Accept(ctx)
	if err != nil || ap.String() != "203.0.113.7:51234" {
		t.Fatalf("after verify: %v %v", ap, err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("stream bytes %q %v", buf, err)
	}
}

// Proves SPEC §10: NewIdentity refuses a key of the wrong length.
func TestNewIdentityRefusesBadKey(t *testing.T) {
	for _, n := range []int{0, 32, 63, 65} {
		if _, err := NewIdentity(make(ed25519.PrivateKey, n)); err == nil {
			t.Fatalf("length %d accepted", n)
		}
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	id, err := NewIdentity(key)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := signed.ParsePublicKey(signed.Ed25519, signed.EncodeText(key.Public().(ed25519.PublicKey)))
	if id.Public() != want {
		t.Fatal("Public is not the key's public half")
	}
	cert, err := x509.ParseCertificate(id.cert)
	if err != nil || !strings.Contains(cert.Subject.CommonName, "portalgun") {
		t.Fatal(err)
	}
}
