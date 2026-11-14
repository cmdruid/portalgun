// Package testutil holds what the tests of several packages share. It is
// imported only by tests.
package testutil

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Eventually calls cond repeatedly, a few milliseconds apart, until it
// returns true. If it has not done so within the given time, the test fails
// with what in its message. Tests use it wherever they would otherwise wait
// for a fixed time.
func Eventually(tb testing.TB, within time.Duration, what string, cond func() bool) {
	eventually(tb, within, what, cond)
}

// RepoRoot returns the directory that holds this module's go.mod, found by
// walking up from the current directory.
func RepoRoot() (string, error) {
	return repoRoot()
}

// DNS is a resolver for tests. It answers every address question for any name
// with 127.0.0.1, answers every other question with no records and no error,
// and listens on a loopback UDP and TCP port chosen by the system. It holds no
// TXT record of its own; a name registered with ForwardTXT has its TXT
// questions put to a responder.
type DNS struct {
	// Addr is the resolver's address, as "127.0.0.1:port".
	Addr string

	stop func() error

	mu     sync.RWMutex
	routes map[string]string // lower-case fully qualified name -> responder address
}

// ForwardTXT makes the resolver put the TXT questions for name to the
// responder at addr, over TCP, and relay its answer's code and records. It
// returns the function that removes the registration. A registered name that
// the responder cannot be reached for is answered with a server failure.
// It is safe to call while the resolver serves, and while other tests use it.
func (d *DNS) ForwardTXT(name, addr string) (remove func()) {
	name = strings.ToLower(dns.Fqdn(name))
	d.mu.Lock()
	if d.routes == nil {
		d.routes = make(map[string]string)
	}
	d.routes[name] = addr
	d.mu.Unlock()
	return func() {
		d.mu.Lock()
		if d.routes[name] == addr {
			delete(d.routes, name)
		}
		d.mu.Unlock()
	}
}

// route returns where the TXT questions for name go.
func (d *DNS) route(name string) (string, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	a, ok := d.routes[strings.ToLower(name)]
	return a, ok
}

// StartDNS starts a DNS.
func StartDNS() (*DNS, error) {
	return startDNS()
}

// Stop stops the resolver.
func (d *DNS) Stop() error {
	if d.stop == nil {
		return nil
	}
	return d.stop()
}

// PebbleOptions says how a test certificate authority is started.
type PebbleOptions struct {
	// WorkDir is where its configuration and its log are written. Required.
	WorkDir string
	// TLSPort is the loopback port it connects to when it validates a
	// TLS-ALPN challenge. Required.
	TLSPort int
	// DNSAddr is the resolver it asks for the names it validates. Required;
	// a DNS from StartDNS serves.
	DNSAddr string
}

// Pebble is a running test certificate authority (the Pebble program, pinned
// in tools/go.mod and built by "make tools" into bin/).
type Pebble struct {
	// DirectoryURL is its ACME directory, "https://127.0.0.1:port/dir".
	DirectoryURL string
	// APIRoots verifies the HTTPS certificate of the authority's own
	// endpoints. It says nothing about the certificates the authority issues.
	APIRoots *x509.CertPool

	managementURL string
	logPath       string
	stop          func() error
}

// StartPebble starts the authority and returns once its directory answers.
// It listens on loopback ports chosen by the system, offers the profiles
// "default", "shortlived" (six days) and "brief" (45 seconds), and runs with its random delays and random
// refusals turned off, so that a test's outcome does not depend on chance.
// If bin/pebble is missing, the error says to run "make tools".
func StartPebble(opts PebbleOptions) (*Pebble, error) {
	// Pebble binds ports chosen before it starts; a start lost to another
	// test taking one of them is tried again with new ports.
	var p *Pebble
	var err error
	for range 5 {
		if p, err = startPebble(opts); err == nil || !errors.Is(err, errPebbleExited) {
			break
		}
	}
	return p, err
}

// IssuerRoots asks the authority for the root that signs what it issues, and
// returns it as a pool for verifying the certificates a test obtains.
func (p *Pebble) IssuerRoots() (*x509.CertPool, error) {
	return p.issuerRoots()
}

// IssuerRootPEM returns the same root as IssuerRoots, as PEM, for a program
// that keeps its own list of trusted roots, such as a browser.
func (p *Pebble) IssuerRootPEM() ([]byte, error) {
	return p.issuerRootPEM()
}

// Log returns what the authority has written so far, for a failing test to
// show.
func (p *Pebble) Log() string {
	return p.log()
}

// Stop ends the authority's process and waits for it.
func (p *Pebble) Stop() error {
	if p.stop == nil {
		return nil
	}
	return p.stop()
}

// QuietPort returns a loopback TCP port that is free now and lies below the
// range the kernel gives out by itself, so that no other process asking for
// "any port" can be handed it before the caller binds it. Use it for a port
// that a test chooses first and something binds later.
func QuietPort() (int, error) {
	return quietPort()
}

// PrivateDir returns a new directory that only the test's account can write,
// under directories of the same kind all the way up to a system directory:
// what a program that checks "nobody else could have put this file here"
// requires. A plain t.TempDir() is not enough where the account's umask
// leaves new directories writable by its group.
func PrivateDir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	// The testing package made dir and its parent for this test.
	for _, d := range []string{filepath.Dir(dir), dir} {
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}
