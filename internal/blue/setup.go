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
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"

	"github.com/cmdruid/portalgun/internal/link"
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

	// configFormat is the format of configFile (SPEC §6, "Proposed for
	// phase O", "Versions"): the one this program writes and the only one it
	// reads. A state directory whose configFile is of another format is of
	// another version of portalgun, and nothing else in it is read
	// (CheckVersion). Format 3 ("Proposed for phase P", D-1) records the
	// machine's two choices at setup, allow_ports and host_confines, always
	// written.
	configFormat = 3
	// accountFormat is the format of accountFile and wildcardAccountFile.
	accountFormat = 1
)

// wildcardAccountFile is the second account's record, written once by
// SetupWildcard, in accountFormat.
const wildcardAccountFile = "wildcard-account.json"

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
	ErrNoConfig = errors.New("blue: the state directory has no configuration; run setup")
	// ErrConfig: a configuration or account file cannot be trusted.
	ErrConfig = errors.New("blue: a configuration file in the state directory cannot be read")
	// ErrOtherVersion: the state directory's configuration is of another
	// format than this program's (CheckVersion).
	ErrOtherVersion = errors.New("blue: the state directory is of another version of portalgun; nothing was changed")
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
	ErrCAAIdentity = errors.New("blue: the CAA identity is not valid, or differs from the one recorded at setup")
	// ErrAccount: the authority did not open the account.
	ErrAccount = errors.New("blue: the certificate authority did not open the account")
	// ErrAccountAddress: the authority gave an account address that the
	// pairing string cannot carry.
	ErrAccountAddress = errors.New("blue: the certificate authority gave an account address the pairing string cannot carry")
	// ErrSameAuthority: the second authority is the one chosen at setup, or
	// it gave the first account's address again.
	ErrSameAuthority = errors.New("blue: the second authority must be another than the one chosen at setup; a second account at the same authority is refused")
	// ErrWildcardDiffers: the state directory already holds a second account
	// at another authority, or with another profile or roots file.
	ErrWildcardDiffers = errors.New("blue: the state directory already holds a second account, at another authority or with other settings; nothing was changed")
	// ErrWildcardHalf: only one of the second account's key and its record
	// exists.
	ErrWildcardHalf = errors.New("blue: only one of the second certificate account's key and record exists; run wildcard-issuer again if it stopped part way")
	// ErrNoTerms: the authority's directory gives no terms of service
	// address that can be shown.
	ErrNoTerms = errors.New("blue: the certificate authority's directory gives no terms of service address that can be shown")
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
	// AllowPorts is --allow-ports ("Proposed for phase P", D-1): the
	// machine's portals may lead to ports as well as sockets. Without it
	// the machine takes sockets only.
	AllowPorts bool
	// AllowUnconfined is --allow-unconfined (D-1, D-14): the machine may run
	// on a host that does not confine its network. It is recorded as
	// host_confines false.
	AllowUnconfined bool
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
	// AllowPorts and HostConfines are the machine's choices at setup
	// ("Proposed for phase P", D-1): --allow-ports, and not
	// --allow-unconfined.
	AllowPorts   bool
	HostConfines bool
}

// configJSON is configFile. Every field is always written.
type configJSON struct {
	Format       int    `json:"format"`
	Tunnel       string `json:"tunnel"`
	AdminKey     string `json:"admin_key"`
	Authority    string `json:"authority"`
	Profile      string `json:"profile"`
	Roots        string `json:"roots"`
	AllowPorts   bool   `json:"allow_ports"`
	HostConfines bool   `json:"host_confines"`
}

// accountJSON is accountFile: the account the authority opened, and the
// name the authority goes by in CAA records, as printed in the pairing
// string.
type accountJSON struct {
	Format      int    `json:"format"`
	Account     string `json:"account"`
	CAAIdentity string `json:"caa_identity"`
}

// Setup is `portal-blue setup` (SPEC §4 "Pairing", §9): it records the
// invite and the authority, makes the machine's three keys, opens the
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
	// The machine's two choices are part of the configuration: setting up
	// again with another choice refuses as another invite does (D-1).
	want := configJSON{
		Format:       configFormat,
		Tunnel:       invite.Tunnel,
		AdminKey:     invite.AdminKey,
		Authority:    opts.Authority.DirectoryURL,
		Profile:      opts.Authority.Profile,
		Roots:        opts.AuthorityRootsFile,
		AllowPorts:   opts.AllowPorts,
		HostConfines: !opts.AllowUnconfined,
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
		if err := configVersion(have); err != nil {
			return nil, err
		}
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
		return makePair(pub, rec.CAAIdentity, rec.Account, want)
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
	if err := initLinks(dir); err != nil {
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
	pair, err := makePair(pub, caa, acct.Location, want)
	if err != nil {
		return nil, ErrAccountAddress
	}
	if have == nil {
		if err := dir.WriteOnce(configFile, wantBytes); err != nil {
			return nil, err
		}
	}
	recBytes, err := json.Marshal(accountJSON{Format: accountFormat, Account: acct.Location, CAAIdentity: caa})
	if err != nil {
		return nil, err
	}
	if err := dir.WriteOnce(accountFile, recBytes); err != nil {
		return nil, err
	}
	return pair, nil
}

// initLinks writes an empty links file of the version this program writes,
// if there is none (SPEC §6, "Proposed for phase N", N-30): a machine set up
// starts with a record of spent uses that no grant has listed links into,
// so the first grant's links are not refused as lost. A file already there
// is left as it is.
func initLinks(dir *state.Dir) error {
	if _, err := dir.Read(linksFile, link.MaxState); !errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	data, err := link.NewStore().Encode()
	if err != nil {
		return err
	}
	return dir.WriteOnce(linksFile, data)
}

// WildcardOptions says how SetupWildcard opens the second certificate
// account.
type WildcardOptions struct {
	// Authority is the second certificate authority. Its Profile may be
	// empty: the authority's own default profile.
	Authority Authority
	// AuthorityRootsFile is the path Authority.Roots was read from, or ""
	// for the system's roots. It is remembered, so that Run trusts the same
	// roots.
	AuthorityRootsFile string
	// AgreeTOS says that the operator accepts the second authority's
	// subscriber agreement. SetupWildcard refuses without it.
	AgreeTOS bool
	// CAAIdentity is the authority's own name for itself in CAA records. If
	// empty, the first one the authority's directory lists is used.
	CAAIdentity string
}

// WildcardConfig is what SetupWildcard recorded: the second authority and
// the account it opened there.
type WildcardConfig struct {
	// DirectoryURL and Profile are the second authority's; Profile may be
	// empty.
	DirectoryURL string
	Profile      string
	// RootsFile is the path of its roots, or "" for the system's.
	RootsFile string
	// Account is the account's address, and CAAIdentity the authority's
	// name in CAA records.
	Account     string
	CAAIdentity string
}

// wildcardAccountJSON is wildcardAccountFile.
type wildcardAccountJSON struct {
	Format      int    `json:"format"`
	Authority   string `json:"authority"`
	Profile     string `json:"profile"`
	Roots       string `json:"roots"`
	Account     string `json:"account"`
	CAAIdentity string `json:"caa_identity"`
}

// SetupWildcard is `portal-blue wildcard-issuer` (SPEC §6, "The
// consumer's certificate"): it opens a second certificate account, at a
// second authority, under which the admin may have the machine's wildcard
// certificate issued (grant.Grant.WildcardIssuer), and returns the line that
// carries it to the admin. Nothing of the first authority, its account, its
// key or its certificates changes.
//
// It refuses without opts.AgreeTOS (ErrNotAgreed), and on a state directory
// that Setup has not set up with an account (ErrNoConfig), and then creates
// nothing. The second authority's directory must not be the first's
// (ErrSameAuthority). The second account has its own key,
// keys/wildcard-account.pem, never the first account's, and its record,
// wildcard-account.json (directory, profile, roots file, account address,
// CAA identity); each is written once, the record last.
//
// Once a second account is recorded, SetupWildcard asks the authority
// nothing more: with the same directory, profile and roots file it returns
// the same line, and with any other it refuses (ErrWildcardDiffers). In
// both cases nothing is changed. A run that stopped after making the key
// and before the record finds the same account again: the authority returns
// the account a key already has (RFC 8555 §7.3.1).
//
// The authority is not trusted: its answers are read with size and time
// limits; a profile its directory does not offer is refused (ErrProfile);
// and an account address the line cannot carry, or the first account's
// own, is refused.
func SetupWildcard(ctx context.Context, dir *state.Dir, opts WildcardOptions) (*pairing.WildcardAccount, error) {
	if !opts.AgreeTOS {
		return nil, ErrNotAgreed
	}
	if dir == nil {
		return nil, errNoState
	}
	want := wildcardAccountJSON{
		Format:    accountFormat,
		Authority: opts.Authority.DirectoryURL,
		Profile:   opts.Authority.Profile,
		Roots:     opts.AuthorityRootsFile,
	}
	if err := want.checkAuthority(); err != nil {
		return nil, err
	}
	if opts.CAAIdentity != "" && !validCAAIdentity(opts.CAAIdentity) {
		return nil, ErrCAAIdentity
	}
	first, err := LoadConfig(dir)
	if err != nil {
		return nil, err
	}
	firstAccount, err := readAccountRecord(dir)
	if err != nil {
		return nil, err
	}
	if firstAccount == nil {
		return nil, ErrNoConfig
	}
	if want.Authority == first.DirectoryURL || sameStorage(want.Authority, first.DirectoryURL) {
		return nil, ErrSameAuthority
	}
	priv, err := loadPrivateBase(dir)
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
	portalKey := pub.Portal.String()

	have, err := readWildcardRecord(dir)
	if err != nil {
		return nil, err
	}
	if have != nil {
		// Opened already: the same line, without asking the authority.
		if have.Authority != want.Authority || have.Profile != want.Profile || have.Roots != want.Roots {
			return nil, ErrWildcardDiffers
		}
		if opts.CAAIdentity != "" && opts.CAAIdentity != have.CAAIdentity {
			return nil, ErrCAAIdentity
		}
		if _, err := loadSecondAccount(dir); err != nil {
			return nil, err
		}
		return makeWildcardAccount(portalKey, have.CAAIdentity, have.Account)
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
	if p := want.Profile; p != "" {
		if d.Meta == nil {
			return nil, ErrProfile
		}
		if _, ok := d.Meta.Profiles[p]; !ok {
			return nil, ErrProfile
		}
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
	key, err := initWildcardKey(dir, priv.accountPEM)
	if err != nil {
		return nil, err
	}
	acct, err := client.NewAccount(ctx, acme.Account{
		TermsOfServiceAgreed: true,
		PrivateKey:           key,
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
	if acct.Location == firstAccount.Account {
		return nil, ErrSameAuthority
	}
	line, err := makeWildcardAccount(portalKey, caa, acct.Location)
	if err != nil {
		return nil, err
	}
	want.Account, want.CAAIdentity = acct.Location, caa
	recBytes, err := json.Marshal(want)
	if err != nil {
		return nil, err
	}
	if err := dir.WriteOnce(wildcardAccountFile, recBytes); err != nil {
		return nil, err
	}
	return line, nil
}

// LoadWildcardConfig returns the second account SetupWildcard recorded in
// dir, and false if there is none. A record that cannot be trusted gives
// ErrConfig.
func LoadWildcardConfig(dir *state.Dir) (WildcardConfig, bool, error) {
	if dir == nil {
		return WildcardConfig{}, false, errNoState
	}
	rec, err := readWildcardRecord(dir)
	if err != nil || rec == nil {
		return WildcardConfig{}, false, err
	}
	return WildcardConfig{
		DirectoryURL: rec.Authority, Profile: rec.Profile, RootsFile: rec.Roots,
		Account: rec.Account, CAAIdentity: rec.CAAIdentity,
	}, true, nil
}

// AuthorityTerms reads the authority's directory and returns the address of
// its terms of service, for the operator to read before agreeing to them.
// The address is the authority's word: it is returned only if it is 1 to
// 1000 bytes of printable ASCII with no space, and otherwise the answer is
// ErrNoTerms.
func AuthorityTerms(ctx context.Context, a Authority) (string, error) {
	if !validDirectoryURL(a.DirectoryURL) {
		return "", ErrAuthorityURL
	}
	client := &acme.Client{
		Directory:  a.DirectoryURL,
		HTTPClient: authorityHTTPClient(a.Roots),
		UserAgent:  "portal-blue",
	}
	d, err := client.GetDirectory(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", ErrDirectory
	}
	if d.Meta == nil || !printableWord(d.Meta.TermsOfService, 1000) {
		return "", ErrNoTerms
	}
	return d.Meta.TermsOfService, nil
}

// printableWord reports whether s is 1 to max bytes of printable ASCII
// with no space.
func printableWord(s string, max int) bool {
	if len(s) < 1 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// checkAuthority checks the authority's part of a second account's record:
// its directory, its profile (which may be empty) and its roots file.
func (w wildcardAccountJSON) checkAuthority() error {
	if !validDirectoryURL(w.Authority) {
		return ErrAuthorityURL
	}
	if w.Profile != "" && !validProfile(w.Profile) {
		return ErrProfile
	}
	if w.Roots != "" && !validRootsPath(w.Roots) {
		return ErrRootsFile
	}
	return nil
}

// readWildcardRecord returns the second account SetupWildcard recorded in
// dir, or nil if there is none.
func readWildcardRecord(dir *state.Dir) (*wildcardAccountJSON, error) {
	data, err := dir.Read(wildcardAccountFile, maxConfig)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrConfig
	}
	var w wildcardAccountJSON
	if err := strictJSON(data, &w); err != nil {
		return nil, ErrConfig
	}
	if w.Format != accountFormat || w.checkAuthority() != nil || !validCAAIdentity(w.CAAIdentity) || !pairing.ValidAccount(w.Account) {
		return nil, ErrConfig
	}
	return &w, nil
}

// sameStorage reports whether the certificate library would keep the
// certificates and accounts of the authorities whose directories are a and b
// in the same place: it keys them by the directory's host and path alone.
func sameStorage(a, b string) bool {
	ka := (&certmagic.ACMEIssuer{CA: a}).IssuerKey()
	kb := (&certmagic.ACMEIssuer{CA: b}).IssuerKey()
	return certmagic.StorageKeys.Safe(ka) == certmagic.StorageKeys.Safe(kb)
}

// makeWildcardAccount is the line that carries the second account.
func makeWildcardAccount(portalKey, caa, account string) (*pairing.WildcardAccount, error) {
	w := &pairing.WildcardAccount{Format: pairing.Format, PortalKey: portalKey, Authority: caa, Account: account}
	if err := w.Validate(); err != nil {
		return nil, ErrAccountAddress
	}
	return w, nil
}

// CheckVersion is what every portal-blue command that reads the state
// directory at path does first (SPEC §6, "Proposed for phase O",
// "Versions"), before the directory is opened (state.Open removes what a
// write cut short left) and before any other file in it is opened, created,
// truncated or removed: it opens configFile alone, read-only and without
// following a symbolic link, and reads at most maxConfig bytes of it. A
// configuration of another format than configFormat is ErrOtherVersion:
// the directory is of another version of portalgun, and nothing in it is
// read or changed. Any other file that LoadConfig would not accept as
// current (decodeConfig, the one rule both apply) is ErrConfig. A directory
// that does not exist, or has no configFile, has not been set up: with
// setUp (`run`, `wildcard-issuer`, which need a configuration) it is
// ErrNoConfig; without (`setup`, which makes one) it passes: nil.
func CheckVersion(path string, setUp bool) error {
	f, err := os.OpenFile(filepath.Join(path, configFile), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, fs.ErrNotExist) {
		if setUp {
			return ErrNoConfig
		}
		return nil
	}
	if err != nil {
		return ErrConfig
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return ErrConfig
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil || len(data) > maxConfig {
		return ErrConfig
	}
	_, err = decodeConfig(data)
	return err
}

// decodeConfig is the one rule of the configuration file, which CheckVersion
// (before the state directory is opened) and LoadConfig (after) both apply,
// so that they cannot disagree: another format than configFormat is
// ErrOtherVersion (configVersion); a file that is not exactly one JSON
// object in the spelling Setup writes (strictJSON), or holds a value Setup
// would refuse (configJSON.check), is ErrConfig. It is a pure function.
func decodeConfig(data []byte) (StoredConfig, error) {
	if err := configVersion(data); err != nil {
		return StoredConfig{}, err
	}
	var c configJSON
	if err := strictJSON(data, &c); err != nil {
		return StoredConfig{}, ErrConfig
	}
	// The machine's two choices are always written ("Proposed for phase P",
	// D-1): a file without either is not one Setup wrote, and no choice is
	// read into its absence.
	var present map[string]json.RawMessage
	if err := json.Unmarshal(data, &present); err != nil {
		return StoredConfig{}, ErrConfig
	}
	if _, ok := present["allow_ports"]; !ok {
		return StoredConfig{}, ErrConfig
	}
	if _, ok := present["host_confines"]; !ok {
		return StoredConfig{}, ErrConfig
	}
	sc, err := c.check()
	if err != nil {
		return StoredConfig{}, ErrConfig
	}
	return sc, nil
}

// configVersion is the rule of a configuration's format (SPEC §6,
// "Proposed for phase O", "Versions"): data must be a JSON object with a
// numeric format, read leniently so that a configuration any version wrote
// is told apart from one that is not valid; configFormat passes (nil),
// another number is ErrOtherVersion, anything else ErrConfig. It is a pure
// function.
func configVersion(data []byte) error {
	var v struct {
		Format *int `json:"format"`
	}
	if err := json.Unmarshal(data, &v); err != nil || v.Format == nil {
		return ErrConfig
	}
	if *v.Format != configFormat {
		return ErrOtherVersion
	}
	return nil
}

// LoadConfig returns the configuration Setup recorded in dir, or
// ErrNoConfig. A configuration of another format is ErrOtherVersion
// (configVersion). A file that is too large, is not in the spelling Setup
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
	return decodeConfig(data)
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
	if c.Roots != "" && !validRootsPath(c.Roots) {
		return StoredConfig{}, ErrRootsFile
	}
	return StoredConfig{TunnelName: tn, AdminKey: ak, DirectoryURL: c.Authority, Profile: c.Profile, RootsFile: c.Roots,
		AllowPorts: c.AllowPorts, HostConfines: c.HostConfines}, nil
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
	if a.Format != accountFormat || !validCAAIdentity(a.CAAIdentity) {
		return nil, ErrConfig
	}
	// The address must be one the pairing string carries; checked with a
	// stand-in for the rest of the Pair.
	probe := pairing.Pair{
		Format:         pairing.PairFormat,
		PortalKey:      signed.EncodeText(make([]byte, 32)),
		CertificateKey: signed.EncodeText(make([]byte, 32)),
		Authority:      a.CAAIdentity,
		Account:        a.Account,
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

// makePair is the pairing string's content for these keys and account, with
// the machine's two choices at setup as its configuration c records them
// ("Proposed for phase P", D-2): allow_ports, and host_confines (false is
// --allow-unconfined).
func makePair(pub Keys, caa, account string, c configJSON) (*pairing.Pair, error) {
	p := &pairing.Pair{
		Format:         pairing.PairFormat,
		PortalKey:      pub.Portal.String(),
		CertificateKey: pub.CertificateKeyFingerprint,
		Authority:      caa,
		Account:        account,
		AllowPorts:     c.AllowPorts,
		HostConfines:   c.HostConfines,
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

// validRootsPath accepts an absolute, clean path of at most 4096 bytes with
// no control character.
func validRootsPath(s string) bool {
	return len(s) <= 4096 && filepath.IsAbs(s) && filepath.Clean(s) == s && !hasControl(s)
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

// exactKeys refuses what encoding/json would forgive in an object: a key that
// is not spelled exactly as a field of *v (it matches field names in any
// letter case) and a key given twice (the last wins). v is a pointer to a
// struct whose fields all have a json tag; data must be one JSON object.
func exactKeys(data []byte, v any) error {
	t := reflect.TypeOf(v)
	if t == nil || t.Kind() != reflect.Pointer || t.Elem().Kind() != reflect.Struct {
		return ErrConfig
	}
	allowed := map[string]bool{}
	for i := 0; i < t.Elem().NumField(); i++ {
		allowed[strings.Split(t.Elem().Field(i).Tag.Get("json"), ",")[0]] = true
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return ErrConfig
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok || !allowed[key] || seen[key] {
			return ErrConfig
		}
		seen[key] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return ErrConfig
		}
	}
	return nil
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
	if err := exactKeys(data, v); err != nil {
		return err
	}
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
