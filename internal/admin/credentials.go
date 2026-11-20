package admin

import (
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/key"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/registry"
)

// The fixed texts of the key and link commands and of signing (SPEC §6,
// "Proposed for phase N" and "Proposed for phase O"). None repeats what the
// operator typed.
const (
	msgPayload       = "the payload is at most 128 bytes of printable ASCII, not beginning or ending with a space"
	msgKeyTTLUsage   = "--ttl is never, a duration such as 90m or 12h, or whole days such as 90d, of at most ten years"
	msgLinkOptions   = "the link's options are not allowed: ttl and session up to 7 days, uses 1 to 10, idle up to the session"
	msgIDUsage       = "an identifier is 8 to 32 lower-case hex digits"
	msgCredRevokeOne = "give one identifier, or --all"
	msgCredOpen      = "refused: this portal is open; keys and links are for a restricted portal"
	msgCredWildcard  = "refused: a wildcard has no keys or links; the portals under it have them"
	msgCredPending   = "refused: this portal is pending; keys and links are added once it is active"
	msgLinksFull     = "refused: this portal has 16 links; end one first"
	msgKeysPoolFull  = "refused: the machine's grant holds 2000 keys; end some first"
	msgLinksPoolFull = "refused: the machine's grant holds 300 links; end some first"
	msgGrantSize     = "refused: the machine's grant would be larger than its limit; end some keys or links first"
	msgGrantInvalid  = "refused: the machine's grant would not be valid; nothing was signed"
	msgKeyTaken      = "refused: this key is listed already, as key %s of %s"
	// msgKeyOtherMachine: a machine sees its portals' keys in clear, so a
	// key listed on two machines is one either could use on the other.
	msgKeyOtherMachine = "refused: this key is listed on a portal of another machine, which sees it in clear; give each machine keys of its own"
	msgNoKeyID         = "refused: no key of this portal has that identifier"
	msgManyKeyID       = "refused: more than one key begins so; give more of the identifier"
	msgNoLinkID        = "refused: no link of this portal has that identifier"
	msgManyLinkID      = "refused: more than one link begins so; give more of the identifier"
	msgNoKeys          = "refused: this portal has no keys to end"
	msgNoLinks         = "refused: this portal has no links to end"
	// The texts of a key or a link that is not kept; %s is "key" or "link".
	msgCredUnsent      = "the %s was not added: no grant with it was sent to the gateway, and nothing of it was kept"
	msgCredUnconfirmed = "the %s was not added to the registry: the gateway did not confirm the machine's grant with it. " +
		"If the gateway relayed that grant anyway, the machine may honour the %s until it receives a later grant; " +
		"portalgun push sends the registry as it stands, and is tried once now"
	msgCredUnwritten = "the %s could not be written to standard output, so it is not kept: its record is removed. " +
		"The machine, which has the grant with it, honours it until it receives a later grant; " +
		"portalgun push sends the registry as it stands, and is tried once now"
	msgRepushAccepted = "the gateway accepted the push without the %s: once the machine takes that grant it no longer honours the %s"
	msgRepushFailed   = "the push without the %s did not go through: run portalgun push until the gateway accepts it"
	msgKeyIDUnwritten = "the key was added, but its identifier could not be written to standard output; portalgun key list %s shows it"
	msgKeyBearer      = "A program sends it in the header Authorization: Bearer <key>."
	msgKeyShown       = "The key is shown this once and kept nowhere. Keep it out of logs."
	msgKeyRandom      = "A key must be random: the grant lists its hash and passes through the gateway, which can test guesses against it offline. Give one of at least 80 random bits; 32 characters are a floor, not a measure of strength."
	msgLinkShown      = "The address is the link: anyone who holds it can use it. It is shown this once and kept nowhere."
)

// defaultKeyLife is the life of a key `key generate` makes without --ttl:
// 90 days (SPEC §6, "Proposed for phase O", Decided).
const defaultKeyLife = 90 * 86400

// ---- what a signing does to the credentials ----

// pruned reports whether a signing at now drops c from the grant (SPEC §6,
// "Proposed for phase N", N-24): a key at its expiry, and a link once none
// of its sessions can be alive, at its expiry plus the life of a session.
// It is pure.
func pruned(c registry.Credential, now int64) bool {
	if c.Kind == registry.CredentialKey {
		return c.Expires != 0 && c.Expires <= now
	}
	return now >= c.Expires+c.Session
}

// sinceAt is the since a link has in the grant of serial serial: the serial
// of the first grant that listed it, or serial itself for a link no grant has
// listed (0) or one recorded above serial, as after `push --reset-clock`
// (N-19). It is pure.
func sinceAt(since, serial int64) int64 {
	if since == 0 || since > serial {
		return serial
	}
	return since
}

// grantPlan is one machine's grant as a signing makes it, measured, and what
// that signing does to the machine's credentials: the links it lists (each
// keeps the grant's serial as its since if it had none) and the credentials
// it prunes.
type grantPlan struct {
	payload       []byte
	links, pruned []string
	// late are the links left out because they expire more than
	// grant.CredentialWindow after the signing, as a clock set back makes.
	late []lateLink
}

// lateLink is a link a grant does not list for that reason: its portal and
// identifier.
type lateLink struct{ portal, id string }

// planGrant makes machine b's grant from its active names act and the
// credentials of its portals creds, in grant.Format, for the gateway's
// tunnel name, with serial serial, signed at now and expiring at expires,
// and measures it: its payload in the one accepted spelling, which is what
// is signed. Its credentials are good until grant.CredentialsUntil (N-3),
// whether it lists any or not. A credential of a portal the grant does not list
// is left as it is. It returns the refusal instead when the grant would be
// larger than grant.MaxGrant or would not be valid. A link that expires more
// than grant.CredentialWindow after now is not listed (the grant's own
// validation would refuse it) and is reported in the plan's late: it stays
// in the registry with its since, and is listed again by itself once a
// signing falls within the window of its expiry. It is pure.
func planGrant(b registry.Blue, act []registry.Name, creds []registry.Credential, tunnel string, serial, now, expires int64) (grantPlan, string) {
	return planGrantKnown(b, act, creds, tunnel, serial, now, expires, registry.KnownAuthorityHost)
}

// planGrantKnown is planGrant with known, the table of known authorities
// the grant's Authorities are taken from (grantAuthorities): in every
// program registry.KnownAuthorityHost (Env.KnownAuthority).
func planGrantKnown(b registry.Blue, act []registry.Name, creds []registry.Credential, tunnel string, serial, now, expires int64, known func(string) bool) (grantPlan, string) {
	issuer := ""
	if b.OwnAuthority() {
		issuer = b.WildcardAccount
	}
	entries, wildcard := grantEntries(act, issuer)
	g := grant.Grant{
		Format: grant.Format, Portal: b.Name, PortalKey: b.Pair.PortalKey, Tunnel: tunnel,
		Serial: serial, Signed: now, Expires: expires, CredentialsUntil: grant.CredentialsUntil(now, expires),
		Wildcard: wildcard, Authorities: grantAuthorities(b, known), Entries: entries,
	}
	if wildcard != "" && b.OwnAuthority() {
		g.WildcardIssuer = b.WildcardAccount
	}
	at := map[string]int{}
	for i, e := range g.Entries {
		at[e.Name] = i
	}
	var p grantPlan
	for _, c := range creds {
		i, ok := at[c.Name]
		switch {
		case !ok:
			continue
		case pruned(c, now):
			p.pruned = append(p.pruned, c.ID)
			continue
		}
		e := &g.Entries[i]
		if c.Kind == registry.CredentialKey {
			e.Keys = append(e.Keys, grant.Key{ID: c.ID, Hash: c.Hash, Expires: c.Expires, Minted: c.Minted})
			continue
		}
		if c.Expires-now > grant.CredentialWindow {
			p.late = append(p.late, lateLink{portal: c.Name, id: c.ID})
			continue
		}
		e.Links = append(e.Links, grant.Link{ID: c.ID, Hash: c.Hash, Since: sinceAt(c.Since, serial), Expires: c.Expires,
			Uses: c.Uses, Session: c.Session, Idle: c.Idle, Payload: c.Payload})
		p.links = append(p.links, c.ID)
	}
	for i := range g.Entries {
		e := &g.Entries[i]
		slices.SortFunc(e.Keys, func(a, b grant.Key) int { return strings.Compare(a.ID, b.ID) })
		slices.SortFunc(e.Links, func(a, b grant.Link) int { return strings.Compare(a.ID, b.ID) })
	}
	payload, err := g.Marshal()
	switch {
	case errors.Is(err, grant.ErrSize):
		return grantPlan{}, msgGrantSize
	case err != nil:
		return grantPlan{}, msgGrantInvalid
	}
	p.payload = payload
	return p, ""
}

// ---- the commands ----

// random is where the run's random bytes come from: Env.Rand, or the
// system's source.
func (r *runner) random() io.Reader {
	if r.env.Rand != nil {
		return r.env.Rand
	}
	return rand.Reader
}

// credKind names a kind in the words of the commands.
type credKind struct {
	kind registry.CredentialKind
	word string // "key" or "link"
	// most is how many of the kind one portal holds at most, 0 for no
	// number of its own, and pool how many one machine's portals hold at
	// most (keys and links apart: O-11).
	most, pool int
	// poolFull is the refusal when the machine's portals hold pool.
	poolFull string
	// The fixed texts: no room, no identifier and more than one that
	// matches, and nothing to end; all ends every one, one ends one.
	full, noID, manyID, noneToEnd, all, one string
}

var (
	keyKind = credKind{kind: registry.CredentialKey, word: "key", pool: grant.MaxKeys, poolFull: msgKeysPoolFull,
		noID: msgNoKeyID, manyID: msgManyKeyID,
		noneToEnd: msgNoKeys,
		all:       "every key of %s ends when the machine receives the grant",
		one:       "key %s of %s ends when the machine receives the grant"}
	linkKind = credKind{kind: registry.CredentialLink, word: "link", most: grant.MaxLinksPerPortal, pool: grant.MaxLinks, poolFull: msgLinksPoolFull,
		full: msgLinksFull, noID: msgNoLinkID, manyID: msgManyLinkID,
		noneToEnd: msgNoLinks,
		all:       "every link and session of %s ends when the machine receives the grant",
		one:       "link %s of %s ends with its sessions when the machine receives the grant"}
)

// parseKeyTTL reads --ttl of a key: never, which is no expiry (0), or a
// life parseLife reads, of at most grant.MaxKeyTTL seconds.
func parseKeyTTL(s string) (int64, bool) {
	if s == "never" {
		return 0, true
	}
	life, err := parseLife(s)
	return life, err == nil
}

// parseKeyAdd reads `key add <portal> [--file <path>] [--ttl
// <duration>|<days>d|never]`: a key the application made, with no expiry
// unless --ttl gives one. The key itself is never an argument.
func parseKeyAdd(rest []string) parsed {
	fs := newFlagSet("key add")
	file := fs.String("file", "", "")
	ttl := fs.String("ttl", "never", "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 1 {
		return usageErr("")
	}
	life, ok := parseKeyTTL(*ttl)
	if !ok {
		return usageErr(msgKeyTTLUsage)
	}
	name, path := pos[0], *file
	return parsed{act: func(r *runner) int { return r.cmdKeyAdd(name, path, life) }}
}

// parseKeyGenerate reads `key generate <portal> [--ttl
// <duration>|<days>d|never]`: a key portalgun makes, with a life of
// defaultKeyLife unless --ttl gives another. A key has no payload (O-14).
func parseKeyGenerate(rest []string) parsed {
	fs := newFlagSet("key generate")
	ttl := fs.String("ttl", "", "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 1 {
		return usageErr("")
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	life := int64(defaultKeyLife)
	if given["ttl"] {
		if life, ok = parseKeyTTL(*ttl); !ok {
			return usageErr(msgKeyTTLUsage)
		}
	}
	name := pos[0]
	return parsed{act: func(r *runner) int { return r.cmdKeyGenerate(name, life) }}
}

// parseLinkGenerate reads `link generate <portal> [--ttl <d>] [--uses <n>]
// [--session <d>] [--idle <d>] [--payload <text>]`: the options of
// link.Options, each default when not given, and checked by its rules.
func parseLinkGenerate(rest []string) parsed {
	fs := newFlagSet("link generate")
	ttl := fs.String("ttl", "", "")
	uses := fs.String("uses", "", "")
	session := fs.String("session", "", "")
	idle := fs.String("idle", "", "")
	payload := fs.String("payload", "", "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 1 {
		return usageErr("")
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	var o link.Options
	bad := false
	dur := func(flag string, v string) time.Duration {
		if !given[flag] {
			return 0
		}
		secs, err := parseLife(v)
		if err != nil {
			bad = true
		}
		return time.Duration(secs) * time.Second
	}
	o.TTL, o.Session, o.Idle = dur("ttl", *ttl), dur("session", *session), dur("idle", *idle)
	if given["uses"] {
		n, err := strconv.Atoi(*uses)
		if err != nil || n < 1 {
			bad = true
		}
		o.Uses = n
	}
	if !grant.ValidPayload(*payload) {
		return usageErr(msgPayload)
	}
	o.Payload = *payload
	o = o.Filled()
	if bad || o.Validate() != nil {
		return usageErr(msgLinkOptions)
	}
	name := pos[0]
	return parsed{act: func(r *runner) int { return r.cmdLinkGenerate(name, o) }}
}

// parseCredList reads `key list <portal>` and `link list <portal>`.
func parseCredList(rest []string, k credKind) parsed {
	return parseOne(rest, func(r *runner, arg string) int { return r.cmdCredList(arg, k) })
}

// validIDPrefix reports whether s may name a credential by its identifier:
// 8 to 32 lower-case hex digits.
func validIDPrefix(s string) bool {
	if len(s) < 8 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !(s[i] >= '0' && s[i] <= '9' || s[i] >= 'a' && s[i] <= 'f') {
			return false
		}
	}
	return true
}

// parseCredRevoke reads `key revoke <portal> <id>|--all` and the same of
// link: exactly one of an identifier and --all.
func parseCredRevoke(rest []string, k credKind) parsed {
	fs := newFlagSet(k.word + " revoke")
	all := fs.Bool("all", false, "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) < 1 || len(pos) > 2 {
		return usageErr("")
	}
	if *all == (len(pos) == 2) {
		return usageErr(msgCredRevokeOne)
	}
	name, id := pos[0], ""
	if !*all {
		if id = pos[1]; !validIDPrefix(id) {
			return usageErr(msgIDUsage)
		}
	}
	return parsed{act: func(r *runner) int { return r.cmdCredRevoke(name, id, k) }}
}

// credPortal is the portal a key or link command acts on: registered,
// not a wildcard, and restricted. It returns the fixed refusal instead.
func (r *runner) credPortal(arg string) (registry.Name, int, bool) {
	n, code, ok := r.portalNamed(arg, true)
	switch {
	case !ok:
		return registry.Name{}, code, false
	case n.Kind == registry.KindWildcard:
		return registry.Name{}, r.fail(msgCredWildcard), false
	case !n.Access.Restricted():
		return registry.Name{}, r.fail(msgCredOpen), false
	}
	return n, exitOK, true
}

// cmdKeyAdd is `key add`: the key an application made, read from the file
// path, standard input or a prompt (readKeyInput), is listed under portal
// arg by its hash, not minted, for life seconds (0: for ever). The portal is
// judged before the key is read. The key's bytes go into its hash and are
// zeroed; it prints the key's identifier alone on standard output.
func (r *runner) cmdKeyAdd(arg, path string, life int64) int {
	n, code, ok := r.credPortal(arg)
	if !ok {
		return code
	}
	if n.State != registry.StateActive {
		return r.fail(msgCredPending)
	}
	in, why := r.readKeyInput(path)
	defer clear(in)
	if why != "" {
		return r.fail(why)
	}
	line, why := keyOfInput(in)
	if why != "" {
		return r.fail(why)
	}
	h, ok := key.HashOfBytes(line)
	clear(in)
	if !ok {
		return r.fail(msgKeyForm)
	}
	id, err := key.NewID(r.random())
	if err != nil {
		return r.fail("no random bytes could be read")
	}
	now := r.now()
	c := registry.Credential{ID: id, Name: n.Name, Kind: registry.CredentialKey, Hash: h.Text(), Made: now}
	if life != 0 {
		c.Expires = now + life
	}
	return r.makeCredential(n, c, keyKind, "key add", false, func() error {
		if _, err := fmt.Fprintln(r.env.Stdout, c.ID); err != nil {
			return err
		}
		r.warn("key " + c.ID + " of " + n.Name + " expires " + when(c.Expires))
		r.warn(msgKeyRandom)
		return nil
	})
}

// cmdKeyGenerate is `key generate`: a key of portal arg, made by portalgun
// (minted) from 256 random bits, that lives for life seconds (0: for ever)
// from now. It prints the key alone on standard output.
func (r *runner) cmdKeyGenerate(arg string, life int64) int {
	n, code, ok := r.credPortal(arg)
	if !ok {
		return code
	}
	secret, err := key.NewSecret(r.random())
	if err != nil {
		return r.fail("no random bytes could be read")
	}
	id, err := key.NewID(r.random())
	if err != nil {
		return r.fail("no random bytes could be read")
	}
	now := r.now()
	c := registry.Credential{ID: id, Name: n.Name, Kind: registry.CredentialKey, Hash: secret.Hash().Text(),
		Made: now, Minted: true}
	if life != 0 {
		c.Expires = now + life
	}
	return r.makeCredential(n, c, keyKind, "key generate", true, func() error {
		if _, err := fmt.Fprintln(r.env.Stdout, secret.Reveal()); err != nil {
			return err
		}
		r.warn("key " + c.ID + " of " + n.Name + " expires " + when(c.Expires))
		r.warn(msgKeyBearer)
		r.warn(msgKeyShown)
		return nil
	})
}

// cmdLinkGenerate is `link generate`: a link of portal arg with the
// options o, which are filled and valid.
func (r *runner) cmdLinkGenerate(arg string, o link.Options) int {
	n, code, ok := r.credPortal(arg)
	if !ok {
		return code
	}
	tok, err := link.NewToken(r.random())
	if err != nil {
		return r.fail("no random bytes could be read")
	}
	id, err := link.NewID(r.random())
	if err != nil {
		return r.fail("no random bytes could be read")
	}
	now := r.now()
	c := registry.Credential{ID: string(id), Name: n.Name, Kind: registry.CredentialLink, Hash: tok.Hash().Text(),
		Made: now, Expires: now + int64(o.TTL/time.Second), Payload: o.Payload,
		Uses: o.Uses, Session: int64(o.Session / time.Second), Idle: int64(o.Idle / time.Second)}
	return r.makeCredential(n, c, linkKind, "link generate", true, func() error {
		if _, err := fmt.Fprintf(r.env.Stdout, "https://%s%s?t=%s\n", n.Name, link.Path, tok.Reveal()); err != nil {
			return err
		}
		r.warn("link " + c.ID + " of " + n.Name + " expires " + when(c.Expires) + ", uses " + strconv.Itoa(c.Uses) +
			", sessions of " + (time.Duration(c.Session) * time.Second).String() + ", idle " + (time.Duration(c.Idle) * time.Second).String())
		r.warn(msgLinkShown)
		return nil
	})
}

// makeCredential keeps c, a new credential of the active portal n, signs
// the machine's grant with it and pushes it, and only once the gateway has
// accepted that grant runs show, which prints the secret or, for a key the
// application made, its identifier. In this order
// nothing is printed that is not in a signed grant the gateway took, and
// nothing is kept that was not printed: when the grant cannot be made, the
// push does not go through, or the gateway leaves the machine's grant out,
// the row is removed again and the secret is never shown. Everything the
// signing and the push print goes to standard error, so that the secret's
// line is the first and only line on standard output.
//
// A grant that was sent but not confirmed may still have been relayed to
// the machine, by a gateway that says otherwise; and when secret is true
// and show cannot write the secret, the grant that lists it was accepted
// but nobody holds the secret. In both cases the row is removed and the
// registry as it now stands is pushed once more (repush), so that the
// machine stops honouring the credential once it takes that grant. When
// show cannot write a key's identifier (secret false), the key stays:
// `key list` shows its identifier.
//
// Before anything is kept, the portal must be active, have room for one
// more of its kind, the machine's grant room for one more credential, a key
// must not be listed already, and the grant with it must be one that can be
// signed (planGrant measures it). act names the command in the record of
// actions.
func (r *runner) makeCredential(n registry.Name, c registry.Credential, k credKind, act string, secret bool, show func() error) int {
	if n.State != registry.StateActive {
		return r.fail(msgCredPending)
	}
	b, err := r.reg.GetBlue(n.Blue)
	if err != nil {
		return r.regErr(err)
	}
	if why, err := r.roomFor(b, c, k); err != nil {
		return r.regErr(err)
	} else if why != "" {
		return r.fail(why)
	}
	var taken *registry.KeyTaken
	if err := r.reg.AddCredential(c); errors.As(err, &taken) {
		return r.fail(fmt.Sprintf(msgKeyTaken, taken.ID, taken.Name))
	} else if errors.Is(err, registry.ErrKeyOtherMachine) {
		return r.fail(msgKeyOtherMachine)
	} else if err != nil {
		return r.regErr(err)
	}
	r.toStderr = true
	res := r.signPush(b.Red, false)
	r.toStderr = false
	if res.code != exitOK || res.left[b.Name] {
		if _, err := r.reg.RemoveCredentials(n.Name, c.Kind, []string{c.ID}); err != nil {
			return r.fail("the " + k.word + " was not made, but its record could not be removed: end it with portalgun " +
				k.word + " revoke " + n.Name + " " + c.ID)
		}
		if !res.sent {
			return r.fail(fmt.Sprintf(msgCredUnsent, k.word))
		}
		r.fail(fmt.Sprintf(msgCredUnconfirmed, k.word, k.word))
		return r.repush(b.Red, b.Name, k)
	}
	r.logAction(act + " " + n.Name + " " + c.ID)
	werr := show()
	switch {
	case werr == nil:
		return exitOK
	case !secret:
		return r.fail(fmt.Sprintf(msgKeyIDUnwritten, n.Name))
	}
	if _, err := r.reg.RemoveCredentials(n.Name, c.Kind, []string{c.ID}); err != nil {
		return r.fail("the " + k.word + " could not be written to standard output, and its record could not be removed: end it with portalgun " +
			k.word + " revoke " + n.Name + " " + c.ID)
	}
	r.logAction(k.word + " revoke " + n.Name + " " + c.ID)
	r.fail(fmt.Sprintf(msgCredUnwritten, k.word))
	return r.repush(b.Red, b.Name, k)
}

// repush pushes the registry as it stands to gateway red once more, after a
// credential of kind k on machine blue was removed, prints its outcome in
// one fixed line on standard error, and returns 1: the command did not do
// what it was asked.
func (r *runner) repush(red, blue string, k credKind) int {
	r.toStderr = true
	res := r.signPush(red, false)
	r.toStderr = false
	if res.code != exitOK || res.left[blue] {
		return r.fail(fmt.Sprintf(msgRepushFailed, k.word))
	}
	return r.fail(fmt.Sprintf(msgRepushAccepted, k.word, k.word))
}

// roomFor returns the refusal for adding c to machine b, or "": a key must
// not be listed on the machine already (naming the identifier it has), the
// portal's links and the machine's keys (or links) must have room for one
// more, and the machine's grant with c in it must be one that can be signed
// now. Only a registry failure is an error.
func (r *runner) roomFor(b registry.Blue, c registry.Credential, k credKind) (string, error) {
	creds, err := r.reg.Credentials(b.Name)
	if err != nil {
		return "", err
	}
	mine, pool := 0, 0
	for _, o := range creds {
		if o.Kind == registry.CredentialKey && c.Kind == registry.CredentialKey && o.Hash == c.Hash {
			return fmt.Sprintf(msgKeyTaken, o.ID, o.Name), nil
		}
		if o.Kind == c.Kind {
			pool++
			if o.Name == c.Name {
				mine++
			}
		}
	}
	switch {
	case k.most > 0 && mine >= k.most:
		return k.full, nil
	case pool >= k.pool:
		return k.poolFull, nil
	}
	act, err := r.reg.ActiveNames(b.Name)
	if err != nil {
		return "", err
	}
	red, err := r.reg.GetRed(b.Red)
	if err != nil {
		return "", err
	}
	lifetime, err := r.reg.GrantLifetime()
	if err != nil {
		return "", err
	}
	sg, err := r.reg.GetSigning()
	if err != nil {
		return "", err
	}
	now := r.now()
	_, why := planGrantKnown(b, act, append(creds, c), "tunnel."+red.Zone,
		grant.NextSerial(sg.LastSerial, now), now, now+lifetime, r.knownAuthority())
	return why, nil
}

// cmdCredList is `key list` and `link list`: one line for each credential
// of the kind, ascending by identifier, never its hash or its secret. A
// link's line has what the machine's newest report says of it, and a last
// line says how old that report is.
func (r *runner) cmdCredList(arg string, k credKind) int {
	n, code, ok := r.credPortal(arg)
	if !ok {
		return code
	}
	cs, err := r.reg.PortalCredentials(n.Name, k.kind)
	if err != nil {
		return r.regErr(err)
	}
	if k.kind == registry.CredentialKey {
		for _, c := range cs {
			r.say("%s", keyLine(c))
		}
		return exitOK
	}
	b, err := r.reg.GetBlue(n.Blue)
	if err != nil {
		return r.regErr(err)
	}
	rep, err := r.storedReport(b)
	if err != nil {
		return r.regErr(err)
	}
	rows := map[string]grant.LinkUse{}
	if rep != nil {
		for _, l := range rep.Links {
			rows[l.ID] = l
		}
	}
	for _, c := range cs {
		row, ok := rows[c.ID]
		r.say("%s", linkLine(c, row, ok))
	}
	if rep == nil {
		r.say("no report from machine %s yet: what is used and the sessions are not known", b.Name)
		return exitOK
	}
	age := max(r.now()-rep.Time, 0)
	r.say("used and sessions as machine %s reported them at %s, %s ago", b.Name, rfc3339(rep.Time),
		(time.Duration(age) * time.Second).String())
	return exitOK
}

// storedReport is machine b's newest stored report that opens under its
// key, or nil.
func (r *runner) storedReport(b registry.Blue) (*grant.Report, error) {
	stored, ok, err := r.reg.ReportAt(b.Name, r.now())
	if err != nil || !ok {
		return nil, err
	}
	rep, good := openReport(stored.Envelope, b)
	if !good {
		return nil, nil
	}
	return rep, nil
}

// shownPayload is a payload as the listings print it: quoted, or "-" for
// none.
func shownPayload(p string) string {
	if p == "" {
		return "-"
	}
	return strconv.Quote(p)
}

// keyLine is a key's line in `key list`: its identifier, when it was made,
// its expiry or never, and generated (portalgun made it) or added (the
// application did); never its hash.
func keyLine(c registry.Credential) string {
	who := "added"
	if c.Minted {
		who = "generated"
	}
	return c.ID + " made " + rfc3339(c.Made) + " expires " + when(c.Expires) + " " + who
}

// linkLine is a link's line in `link list`; row is the report's row for it,
// if ok. The link is listed in grants until its expiry plus a session's life.
func linkLine(c registry.Credential, row grant.LinkUse, ok bool) string {
	left, sessions := "?", "?"
	if ok {
		left, sessions = strconv.Itoa(max(c.Uses-row.Used, 0)), strconv.Itoa(row.Sessions)
	}
	return c.ID + " made " + rfc3339(c.Made) + " expires " + rfc3339(c.Expires) + " uses " + strconv.Itoa(c.Uses) +
		" left " + left + " sessions " + sessions + " listed until " + rfc3339(c.Expires+c.Session) +
		" payload " + shownPayload(c.Payload)
}

// cmdCredRevoke is `key revoke` and `link revoke`: the one credential of the
// kind whose identifier begins with id, or with id empty every one, is
// removed, and the machine's grant is signed and pushed.
func (r *runner) cmdCredRevoke(arg, id string, k credKind) int {
	n, code, ok := r.credPortal(arg)
	if !ok {
		return code
	}
	cs, err := r.reg.PortalCredentials(n.Name, k.kind)
	if err != nil {
		return r.regErr(err)
	}
	var ids []string
	for _, c := range cs {
		if id != "" && strings.HasPrefix(c.ID, id) {
			ids = append(ids, c.ID)
		}
	}
	switch {
	case id == "" && len(cs) == 0:
		return r.fail(k.noneToEnd)
	case id != "" && len(ids) == 0:
		return r.fail(k.noID)
	case id != "" && len(ids) > 1:
		return r.fail(k.manyID)
	}
	if _, err := r.reg.RemoveCredentials(n.Name, k.kind, ids); err != nil {
		return r.regErr(err)
	}
	b, err := r.reg.GetBlue(n.Blue)
	if err != nil {
		return r.regErr(err)
	}
	if id == "" {
		r.logAction(k.word + " revoke " + n.Name + " --all")
		r.say(k.all, n.Name)
	} else {
		r.logAction(k.word + " revoke " + n.Name + " " + ids[0])
		r.say(k.one, ids[0], n.Name)
	}
	return r.signAndPush(b.Red)
}
