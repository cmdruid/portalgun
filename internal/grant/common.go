package grant

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
)

// The rules a refusal can name. Each is a fixed text; none holds input.
const (
	ruleNil                = "no value"
	rulePortal             = "machine is not one label"
	ruleKey                = "key is not an Ed25519 public key in its accepted form"
	ruleTunnel             = "tunnel is not tunnel.<zone>"
	ruleSerial             = "serial is below 1"
	ruleSigned             = "signed is below 1"
	ruleExpires            = "expires is not after signed"
	ruleWildcard           = "wildcard is not one label"
	ruleWildcardRsvd       = "wildcard label is reserved"
	ruleWildcardZone       = "wildcard and zone do not make a name"
	ruleIssuerNoWild       = "wildcard issuer without a wildcard"
	ruleIssuerForm         = "wildcard issuer is not an account address"
	ruleIssuerUnlistedOnly = "a wildcard with an issuer of its own holds unlisted portals only"
	ruleServedNil          = "served is nil"
	ruleServedMany         = "more than 40 served names"
	ruleServedName         = "served name is not a valid name"
	ruleServedDup          = "a served name appears twice"
	ruleServedOrder        = "served names are not in ascending order"
	ruleEntriesNil         = "entries is nil"
	ruleKind               = "entry is of an unknown kind"
	ruleStaticName         = "static name is not one label under the zone"
	ruleStaticRsvd         = "static name uses a reserved label"
	ruleStaticWild         = "static name uses the wildcard label"
	ruleFixedNoWild        = "fixed entry without a wildcard"
	ruleFixedName          = "fixed name is not one label under the wildcard"
	ruleAccess             = "access is not open or restricted"
	rulePort               = "port is not from 1 to 65535"
	ruleDestOne            = "an entry leads to exactly one of a port and a socket"
	ruleSocketPath         = "a socket is a plain absolute path of at most 256 bytes"
	ruleServedDest         = "a served name leads to exactly one of a port and a socket"
	ruleServedPort         = "a served port is not from 1 to 65535"
	ruleServedSocket       = "a served socket is not a plain absolute path of at most 256 bytes"
	ruleServedPath         = "a socket has a path word and a port has none"
	ruleStateWord          = "a state word is not one of the fixed words"
	ruleRoutePath          = "route path is not a plain path of at most 256 bytes"
	ruleRouteMethods       = "route methods are not ascending, distinct, known and not empty"
	ruleRouteBody          = "route max_body is not from 0 to 16 MiB"
	ruleUnlisted           = "an entry marked unlisted is not a fixed name of 26 random characters"
	ruleTooManyNames       = "more than 40 static, fixed and wildcard entries"
	ruleNamesDup           = "a name appears twice in the grant"
	ruleOrder              = "entries are not in ascending order of name"
	ruleReportTime         = "time or state_created is below 1"
	ruleHeldSerial         = "held serial is below 1"
	ruleHeldHash           = "held hash is not base64url of 32 bytes"
	ruleCertsNil           = "certificates is nil"
	ruleCertsMany          = "more than 41 certificates"
	ruleCertName           = "certificate name is not a valid name"
	ruleCertNumber         = "certificate number is out of range"
	ruleCertError          = "certificate last_error is too long or not printable ASCII"
	ruleCertDup            = "two certificates alike in name and wildcard"
	ruleCertOrder          = "certificates are not in order"
	ruleRefusalWhat        = "refusal what is not grant or statement"
	ruleRefusalSerial      = "refusal serial is negative"
	ruleRefusalReason      = "refusal reason is not 1 to 100 printable ASCII bytes"
	ruleRefusalTime        = "refusal time is below 1"
	ruleLinksNil           = "links is nil"
	ruleLinksReported      = "more than 300 links reported"
	ruleLinkRowID          = "a reported link's identifier is not 32 lower-case hex digits"
	ruleLinkCount          = "a reported link's uses or sessions are out of range"
	ruleLinkDup            = "a reported link appears twice"
	ruleLinkOrder          = "reported links are not in ascending order of identifier"
	ruleLinksFrom          = "links_from is negative"
	ruleTunnelStmt         = "grant tunnel differs from the statement's"
	rulePortalKeyDup       = "machine key already taken by an earlier grant"
	ruleNameHeld           = "a name or wildcard already held by an earlier grant"
	ruleStmtKey            = "statement names another tunnel key"
	ruleOtherPush          = "grant not signed with the file's statement"
	ruleUnlistedOpen       = "unlisted entry that is open"

	// Rules of a wildcard portal, the gateway's relay and the confined
	// machine ("Proposed for phase P", P-C4, P-C12, D-12, D-14).
	ruleWildportName     = "wildcard portal's name is not one label under the zone"
	ruleWildportRsvd     = "wildcard portal uses a reserved label"
	ruleWildportWild     = "wildcard portal uses the machine wildcard's label"
	ruleWildportStatic   = "a static name has a wildcard portal's label"
	ruleWildportOpen     = "a wildcard portal is open"
	ruleWildportRoute    = "a wildcard portal has no route"
	ruleWildportUnlisted = "a wildcard portal is not unlisted"
	ruleWildportKeys     = "a wildcard portal lists no keys"
	ruleWildportLinks    = "a wildcard portal lists no links"
	ruleWildportIssuer   = "wildcard portal's issuer is not an account address"
	ruleIssuerPlace      = "an issuer on an entry that is not a wildcard portal"
	ruleAuthoritiesMany  = "more than 2 authorities"
	ruleAuthorityName    = "an authority is not a name in canonical form"
	ruleAuthoritiesOrder = "authorities are not in strictly ascending order"
	ruleNetworkWord      = "network is not unconfined"

	// Rules of the credentials a grant lists (SPEC §6, "Proposed for phase
	// N").
	ruleCredentialsUntil  = "credentials_until is not after signed, at most expires and at most seven days after signed"
	ruleCredentialIDDup   = "an identifier appears twice in the grant"
	ruleCredentialHashDup = "a hash appears twice in the grant"
	ruleCredentialID      = "a credential's identifier is not 32 lower-case hex digits"
	ruleCredentialHash    = "a credential's hash is not base64url of 32 bytes"
	ruleKeysPlace         = "keys on an entry that is not restricted"
	ruleLinksPlace        = "links on an entry that is not restricted"
	ruleKeysMany          = "a grant holds at most 2000 keys"
	ruleLinksGrant        = "a grant holds at most 300 links"
	ruleLinksMany         = "a portal holds at most 16 links"
	ruleKeysOrder         = "keys are not in ascending order of identifier"
	ruleLinksOrder        = "links are not in ascending order of identifier"
	ruleKeyExpires        = "a key's expires is negative"
	rulePayload           = "a link's payload is at most 128 bytes of printable ASCII, not beginning or ending with a space"
	ruleLinkSince         = "a link was first listed by this grant or an earlier one"
	ruleLinkExpires       = "a link's expires is below 1"
	ruleLinkWindow        = "a link expires at most seven days after the grant's signing"
	ruleLinkUses          = "a link's uses are not from 1 to 10"
	ruleLinkSession       = "a link's session is not from 1 second to seven days"
	ruleLinkIdle          = "a link's idle is not from 1 second to its session"
)

// MaxSocketPath is the most bytes a socket's path may hold.
const MaxSocketPath = 256

// ValidSocketPath reports whether s names a socket by a plain absolute path
// (SPEC §6, "Proposed for phase N"): it begins with "/", has at most
// MaxSocketPath bytes, and, split on "/" after the first, every component is
// 1 to 255 bytes of A-Z, a-z, 0-9, '.', '_', '-', '@' and '+', and none is
// "." or "..". So there is no empty component, no trailing "/", no "/"
// alone, and no byte that is not printable ASCII.
func ValidSocketPath(s string) bool {
	if len(s) < 2 || len(s) > MaxSocketPath || s[0] != '/' {
		return false
	}
	for c := range strings.SplitSeq(s[1:], "/") {
		if c == "" || len(c) > 255 || c == "." || c == ".." {
			return false
		}
		for i := 0; i < len(c); i++ {
			b := c[i]
			ok := b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' ||
				b == '.' || b == '_' || b == '-' || b == '@' || b == '+'
			if !ok {
				return false
			}
		}
	}
	return true
}

// The state words of a socket's path, from blue's last walk of it (SPEC §6,
// "Proposed for phase N", N-25), and of a connection (N-26, N-27). Each is
// fixed; none repeats a path, a name or a number.
const (
	WordOK                = "ok"
	WordOwnDirectory      = "blue's own directory"
	WordMissing           = "missing"
	WordNotReachable      = "not reachable"
	WordSymlink           = "symbolic link"
	WordNotDirectory      = "not a directory"
	WordFailed            = "failed"
	WordNotSocket         = "not a socket"
	WordOwnedByRoot       = "owned by root"
	WordOwnedByBlue       = "owned by portal-blue"
	WordDirectoryOwner    = "directory owner"
	WordDirectoryWritable = "directory writable"
	WordNothingListening  = "nothing listening"
	WordTimedOut          = "timed out"
	// WordDirectoryReplaced: the walk found a component missing in a
	// directory that has been removed (link count 0): a bound directory
	// whose original was made again ("Proposed for phase P", D-9).
	WordDirectoryReplaced = "directory replaced"
)

// PathWord reports whether w is a word of a socket's walk (N-25).
func PathWord(w string) bool {
	switch w {
	case WordOK, WordOwnDirectory, WordMissing, WordNotReachable, WordSymlink, WordNotDirectory,
		WordFailed, WordNotSocket, WordOwnedByRoot, WordOwnedByBlue, WordDirectoryOwner, WordDirectoryWritable,
		WordDirectoryReplaced:
		return true
	}
	return false
}

// SocketConnectWord reports whether w is a word of a connection to a
// socket: a walk's word, or one of the connection's own (N-26).
func SocketConnectWord(w string) bool {
	return PathWord(w) || w == WordNothingListening || w == WordTimedOut
}

// PortConnectWord reports whether w is a word of a connection to a port
// (N-27).
func PortConnectWord(w string) bool {
	switch w {
	case WordOK, WordNothingListening, WordTimedOut, WordFailed:
		return true
	}
	return false
}

// PlainPath reports whether s is a route path in plainest form: it begins
// with "/", has at most MaxRoutePath bytes, only bytes 0x21 to 0x7E, none of
// '%', backslash, '?' and '#', no empty segment but a last one (a path may end in one "/") and no segment
// "." or "..". The path "/" alone is valid.
func PlainPath(s string) bool {
	if len(s) < 1 || len(s) > MaxRoutePath || s[0] != '/' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7E || c == '%' || c == '\\' || c == '?' || c == '#' {
			return false
		}
	}
	if s == "/" {
		return true
	}
	segs := strings.Split(s[1:], "/")
	for i, seg := range segs {
		// One "/" may end the path: a service's path may be "/v1/".
		if seg == "" && i == len(segs)-1 {
			continue
		}
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func invalid(rule string) error {
	return fmt.Errorf("%w: %s", ErrInvalid, rule)
}

// checkFormat refuses every format but Format (N-1).
func checkFormat(f int) error {
	if f != Format {
		return ErrFormat
	}
	return nil
}

func validKey(text string) bool {
	_, err := signed.ParsePublicKey(signed.Ed25519, text)
	return err == nil
}

// tunnelZone returns the zone of a "tunnel.<zone>" name.
func tunnelZone(tunnel string) (names.Name, bool) {
	n, err := names.Parse(tunnel)
	if err != nil {
		return names.Name{}, false
	}
	labels := n.Labels()
	if len(labels) < 2 || labels[0] != "tunnel" {
		return names.Name{}, false
	}
	z, err := names.Parse(strings.Join(labels[1:], "."))
	if err != nil {
		return names.Name{}, false
	}
	return z, true
}

func checkTimes(serial, signedAt, expires int64) error {
	if serial < 1 {
		return invalid(ruleSerial)
	}
	if signedAt < 1 {
		return invalid(ruleSigned)
	}
	if expires <= signedAt {
		return invalid(ruleExpires)
	}
	return nil
}

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

// canonical writes v in the one accepted spelling.
func canonical(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

func canonicalLimited(v any, limit int) ([]byte, error) {
	out := canonical(v)
	if out == nil {
		return nil, ErrSpelling
	}
	if len(out) > limit {
		return nil, ErrSize
	}
	return out, nil
}

// parseInto applies the steps shared by the Parse functions.
func parseInto(payload []byte, limit int, v any, validate func() error) error {
	if len(payload) > limit {
		return ErrSize
	}
	if len(payload) == 0 || payload[0] != '{' {
		return ErrSpelling
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return ErrSpelling
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrSpelling
	}
	if err := validate(); err != nil {
		return err
	}
	if !bytes.Equal(canonical(v), payload) {
		return ErrSpelling
	}
	return nil
}
