package blue

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"time"

	"github.com/mholt/acmez/v3/acme"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
)

// The files Setup writes in the state directory, each once: the
// configuration that Run needs, and the account the authority opened.
const (
	configFile  = "config.json"
	accountFile = "account.json"
	maxConfig   = 8 << 10
	maxAccount  = 4 << 10

	// configFormat is the format of configFile and accountFile.
	configFormat = 1
)

// The errors of Setup and LoadConfig. None holds any part of the input or
// of what the authority said.
var (
	// ErrNotAgreed: Setup was not told that the operator accepts the
	// authority's subscriber agreement.
	ErrNotAgreed = errors.New("blue: opening the certificate account means accepting the authority's subscriber agreement; pass the flag that says so")
	// ErrConfigDiffers: the state directory was set up with another invite
	// or another authority.
	ErrConfigDiffers = errors.New("blue: the state directory was set up with another invite or authority; nothing was changed")
	// ErrNoConfig: the state directory has not been set up.
	ErrNoConfig = errors.New("blue: the state directory has no configuration; run init")
	// ErrConfig: a configuration or account file cannot be trusted.
	ErrConfig = errors.New("blue: a configuration file in the state directory cannot be read")
	// ErrInvite: the invite is not valid.
	ErrInvite = errors.New("blue: the invite is not valid")
	// ErrAuthorityURL: the authority's directory address is not an https
	// address blue accepts.
	ErrAuthorityURL = errors.New("blue: the certificate authority's directory address is not a plain https address")
	// ErrProfile: the certificate profile is not a short word.
	ErrProfile = errors.New("blue: the certificate profile is not valid")
	// ErrRootsFile: the remembered path of the authority's roots is not an
	// absolute path.
	ErrRootsFile = errors.New("blue: the authority roots path must be absolute")
	// ErrDirectory: the authority's directory could not be read.
	ErrDirectory = errors.New("blue: the certificate authority's directory could not be read")
	// ErrNoCAAIdentity: the authority's directory names no CAA identity and
	// none was given.
	ErrNoCAAIdentity = errors.New("blue: the certificate authority does not name itself for CAA records; pass its name with --caa-identity")
	// ErrCAAIdentity: the CAA identity is not a name the pairing string
	// carries, or differs from the one recorded.
	ErrCAAIdentity = errors.New("blue: the CAA identity is not valid, or differs from the one recorded at init")
	// ErrAccount: the authority did not open the account.
	ErrAccount = errors.New("blue: the certificate authority did not open the account")
	// ErrAccountAddress: the authority gave an account address that the
	// pairing string cannot carry.
	ErrAccountAddress = errors.New("blue: the certificate authority gave an account address the pairing string cannot carry")
)

// SetupOptions says how Setup opens the certificate account.
type SetupOptions struct {
	// Authority is the certificate authority: its directory, the roots that
	// verify its own HTTPS endpoints, and the profile to ask for.
	Authority Authority
	// AuthorityRootsFile is the path Authority.Roots was read from, or ""
	// for the system's roots. It is remembered in the configuration, so
	// that Run trusts the same roots; Setup itself uses Authority.Roots.
	AuthorityRootsFile string
	// AgreeTOS says that the operator accepts the authority's subscriber
	// agreement. Setup refuses without it.
	AgreeTOS bool
	// CAAIdentity is the authority's own name for itself in CAA records. If
	// empty, the first one the authority's directory lists is used.
	CAAIdentity string
}

// StoredConfig is what Setup recorded and Run needs.
type StoredConfig struct {
	// TunnelName and AdminKey come from the invite.
	TunnelName names.Name
	AdminKey   signed.PublicKey
	// DirectoryURL and Profile are the authority's.
	DirectoryURL string
	Profile      string
	// RootsFile is the path of the authority's roots, or "" for the
	// system's.
	RootsFile string
}

// configJSON is configFile.
type configJSON struct {
	Format    int    `json:"format"`
	Tunnel    string `json:"tunnel"`
	AdminKey  string `json:"admin_key"`
	Authority string `json:"authority"`
	Profile   string `json:"profile"`
	Roots     string `json:"roots"`
}

// accountJSON is accountFile: the account the authority opened, and the
// name the authority goes by in CAA records, as printed in the pairing
// string.
type accountJSON struct {
	Format      int    `json:"format"`
	Account     string `json:"account"`
	CAAIdentity string `json:"caa_identity"`
}

// Setup is `portal-blue init` (SPEC §4 "Pairing", §9): it records the
// invite and the authority, makes the portal's three keys, opens the
// certificate account, and returns the pairing string's content.
//
// It refuses without opts.AgreeTOS, and then creates nothing. The
// configuration (the invite's tunnel name and admin key, the authority's
// directory, profile and roots file) is written once: if the directory
// already holds one that differs in any field, Setup refuses with
// ErrConfigDiffers and changes nothing.
//
// Once an account has been recorded, Setup asks the authority nothing more
// and returns the same Pair again. Before that, it reads the authority's
// directory, makes the keys (Init, and the certificate account key), and
// asks the authority for an account with the account key, agreeing to its
// terms and giving no contact address. For a key that already has an
// account the authority returns that account (RFC 8555 §7.3.1), so running
// Setup again after a crash finds the same one. The configuration and then
// the account's address are written last.
//
// The authority is not trusted: its answers are read with size and time
// limits, and an account address that the pairing string cannot carry is
// refused (ErrAccountAddress).
func Setup(ctx context.Context, dir *state.Dir, invite *pairing.Invite, opts SetupOptions) (*pairing.Pair, error) {
	if !opts.AgreeTOS {
		return nil, ErrNotAgreed
	}
	if dir == nil {
		return nil, errNoState
	}
	if invite == nil || invite.Validate() != nil {
		return nil, ErrInvite
	}
	want := configJSON{
		Format:    configFormat,
		Tunnel:    invite.Tunnel,
		AdminKey:  invite.AdminKey,
		Authority: opts.Authority.DirectoryURL,
		Profile:   opts.Authority.Profile,
		Roots:     opts.AuthorityRootsFile,
	}
	if _, err := want.check(); err != nil {
		return nil, err
	}
	wantBytes, err := json.Marshal(want)
	if err != nil {
		return nil, err
	}
	have, err := dir.Read(configFile, maxConfig)
	switch {
	case err == nil:
		if !bytes.Equal(have, wantBytes) {
			return nil, ErrConfigDiffers
		}
	case errors.Is(err, fs.ErrNotExist):
		have = nil
	default:
		return nil, ErrConfig
	}
	if opts.CAAIdentity != "" && !validCAAIdentity(opts.CAAIdentity) {
		return nil, ErrCAAIdentity
	}

	rec, err := readAccountRecord(dir)
	if err != nil {
		return nil, err
	}
	if rec != nil {
		// Set up already: the same Pair, without asking the authority.
		if have == nil {
			// An account recorded without a configuration is not something
			// Setup writes.
			return nil, ErrConfig
		}
		if opts.CAAIdentity != "" && opts.CAAIdentity != rec.CAAIdentity {
			return nil, ErrCAAIdentity
		}
		priv, err := loadPrivate(dir)
		if err != nil {
			return nil, err
		}
		if priv.account == nil {
			return nil, errKeyPair
		}
		pub, err := priv.public()
		if err != nil {
			return nil, err
		}
		return makePair(pub, rec.CAAIdentity, rec.Account)
	}

	client := &acme.Client{
		Directory:  opts.Authority.DirectoryURL,
		HTTPClient: authorityHTTPClient(opts.Authority.Roots),
		UserAgent:  "portal-blue",
	}
	d, err := client.GetDirectory(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrDirectory
	}
	caa := opts.CAAIdentity
	if caa == "" {
		if d.Meta == nil || len(d.Meta.CAAIdentities) == 0 {
			return nil, ErrNoCAAIdentity
		}
		caa = d.Meta.CAAIdentities[0]
		if !validCAAIdentity(caa) {
			return nil, ErrCAAIdentity
		}
	}

	pub, err := Init(dir)
	if err != nil {
		return nil, err
	}
	accountKey, err := initAccountKey(dir)
	if err != nil {
		return nil, err
	}
	acct, err := client.NewAccount(ctx, acme.Account{
		TermsOfServiceAgreed: true,
		PrivateKey:           accountKey,
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrAccount
	}
	if acct.Status != "valid" {
		return nil, ErrAccount
	}
	pair, err := makePair(pub, caa, acct.Location)
	if err != nil {
		return nil, ErrAccountAddress
	}
	if have == nil {
		if err := dir.WriteOnce(configFile, wantBytes); err != nil {
			return nil, err
		}
	}
	recBytes, err := json.Marshal(accountJSON{Format: configFormat, Account: acct.Location, CAAIdentity: caa})
	if err != nil {
		return nil, err
	}
	if err := dir.WriteOnce(accountFile, recBytes); err != nil {
		return nil, err
	}
	return pair, nil
}

// LoadConfig returns the configuration Setup recorded in dir, or
// ErrNoConfig. A file that is too large, is not in the spelling Setup
// writes, or holds a value Setup would refuse gives ErrConfig.
func LoadConfig(dir *state.Dir) (StoredConfig, error) {
	if dir == nil {
		return StoredConfig{}, errNoState
	}
	data, err := dir.Read(configFile, maxConfig)
	if errors.Is(err, fs.ErrNotExist) {
		return StoredConfig{}, ErrNoConfig
	}
	if err != nil {
		return StoredConfig{}, ErrConfig
	}
	var c configJSON
	if err := strictJSON(data, &c); err != nil {
		return StoredConfig{}, ErrConfig
	}
	sc, err := c.check()
	if err != nil {
		return StoredConfig{}, ErrConfig
	}
	return sc, nil
}

// check validates c and returns it as a StoredConfig.
func (c configJSON) check() (StoredConfig, error) {
	if c.Format != configFormat {
		return StoredConfig{}, ErrConfig
	}
	inv := pairing.Invite{Format: pairing.Format, Tunnel: c.Tunnel, AdminKey: c.AdminKey}
	if inv.Validate() != nil {
		return StoredConfig{}, ErrInvite
	}
	tn, err := names.Parse(c.Tunnel)
	if err != nil {
		return StoredConfig{}, ErrInvite
	}
	ak, err := signed.ParsePublicKey(signed.ECDSAP256, c.AdminKey)
	if err != nil {
		return StoredConfig{}, ErrInvite
	}
	if !validDirectoryURL(c.Authority) {
		return StoredConfig{}, ErrAuthorityURL
	}
	if !validProfile(c.Profile) {
		return StoredConfig{}, ErrProfile
	}
	if c.Roots != "" && (len(c.Roots) > 4096 || !filepath.IsAbs(c.Roots) || filepath.Clean(c.Roots) != c.Roots || hasControl(c.Roots)) {
		return StoredConfig{}, ErrRootsFile
	}
	return StoredConfig{TunnelName: tn, AdminKey: ak, DirectoryURL: c.Authority, Profile: c.Profile, RootsFile: c.Roots}, nil
}

// readAccountRecord returns the account Setup recorded in dir, or nil if
// there is none.
func readAccountRecord(dir *state.Dir) (*accountJSON, error) {
	data, err := dir.Read(accountFile, maxAccount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrConfig
	}
	var a accountJSON
	if err := strictJSON(data, &a); err != nil {
		return nil, ErrConfig
	}
	if a.Format != configFormat || !validCAAIdentity(a.CAAIdentity) {
		return nil, ErrConfig
	}
	// The address must be one the pairing string carries; checked with a
	// stand-in for the rest of the Pair.
	probe := pairing.Pair{
		Format:         pairing.Format,
		PortalKey:      signed.EncodeText(make([]byte, 32)),
		CertificateKey: signed.EncodeText(make([]byte, 32)),
		Authority:      a.CAAIdentity,
		Account:        a.Account,
		Formats:        []int{grant.Format},
	}
	if probe.Validate() != nil {
		return nil, ErrConfig
	}
	return &a, nil
}

// hasAccountRecord reports whether Setup has recorded an account in dir.
func hasAccountRecord(dir *state.Dir) (bool, error) {
	_, err := dir.Read(accountFile, maxAccount)
	switch {
	case err == nil, errors.Is(err, state.ErrTooLarge):
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	default:
		return false, err
	}
}

// makePair is the pairing string's content for these keys and account.
func makePair(pub Keys, caa, account string) (*pairing.Pair, error) {
	var formats []int
	for f := grant.OldestFormat; f <= grant.Format; f++ {
		formats = append(formats, f)
	}
	p := &pairing.Pair{
		Format:         pairing.Format,
		PortalKey:      pub.Portal.String(),
		CertificateKey: pub.CertificateKeyFingerprint,
		Authority:      caa,
		Account:        account,
		Formats:        formats,
	}
	if err := p.Validate(); err != nil {
		return nil, ErrAccountAddress
	}
	return p, nil
}

// validCAAIdentity reports whether s is a name of at least two labels in
// its one spelling, which is the pairing string's rule for Authority.
func validCAAIdentity(s string) bool {
	n, err := names.Parse(s)
	return err == nil && n.String() == s && len(n.Labels()) >= 2
}

// validDirectoryURL accepts an absolute https address with a host, no user
// information and no fragment, of at most 1000 bytes of printable ASCII.
func validDirectoryURL(s string) bool {
	if s == "" || len(s) > 1000 || hasControl(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == "" && u.Opaque == "" && u.String() == s
}

// validProfile accepts 1 to 64 lower-case letters, digits and '-'.
func validProfile(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// strictJSON decodes exactly one JSON object into v, with no unknown field
// and nothing after it.
func strictJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrConfig
	}
	return nil
}

// The limits on talking to the authority while setting up.
const (
	authorityDialTimeout   = 15 * time.Second
	authorityTLSTimeout    = 15 * time.Second
	authorityHeaderTimeout = 30 * time.Second
	authorityTotalTimeout  = 60 * time.Second
	maxAuthorityBody       = 1 << 20
	maxAuthorityHeader     = 64 << 10
)

// authorityHTTPClient is the client Setup talks to the authority with. It
// trusts roots (nil: the system's), ignores the environment's proxy
// settings, follows no redirect, and refuses a response body larger than
// maxAuthorityBody. Nothing in it is shared with any other client.
func authorityHTTPClient(roots *x509.CertPool) *http.Client {
	d := &net.Dialer{Timeout: authorityDialTimeout}
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            d.DialContext,
		TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    authorityTLSTimeout,
		ResponseHeaderTimeout:  authorityHeaderTimeout,
		MaxResponseHeaderBytes: maxAuthorityHeader,
		ForceAttemptHTTP2:      true,
		IdleConnTimeout:        30 * time.Second,
	}
	return &http.Client{
		Transport:     limitedTransport{rt: tr},
		Timeout:       authorityTotalTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// limitedTransport cuts every response body off at maxAuthorityBody: a
// longer one fails to read.
type limitedTransport struct{ rt http.RoundTripper }

func (l limitedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := l.rt.RoundTrip(r)
	if err != nil {
		return resp, err
	}
	resp.Body = &limitedBody{rc: resp.Body, left: maxAuthorityBody}
	return resp, nil
}

var errAuthorityBody = errors.New("blue: the certificate authority's answer is too large")

type limitedBody struct {
	rc   io.ReadCloser
	left int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		// One more byte would be over the limit; see whether there is one.
		var one [1]byte
		n, err := b.rc.Read(one[:])
		if n > 0 {
			return 0, errAuthorityBody
		}
		return 0, err
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.rc.Read(p)
	b.left -= int64(n)
	return n, err
}

func (b *limitedBody) Close() error { return b.rc.Close() }
