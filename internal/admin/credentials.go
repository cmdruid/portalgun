package admin

import (
	"crypto/rand"
	"errors"
	"flag"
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
// "Proposed for phase N"). None repeats what the operator typed.
const (
	msgPayload       = "the payload is at most 128 bytes of printable ASCII, not beginning or ending with a space"
	msgKeyTTLUsage   = "--ttl is a duration such as 90m or 12h, or whole days such as 90d, of at most ten years"
	msgLinkOptions   = "the link's options are not allowed: ttl and session up to 7 days, uses 1 to 10, idle up to the session"
	msgIDUsage       = "an identifier is 8 to 32 lower-case hex digits"
	msgCredRevokeOne = "give one identifier, or --all"
	msgNoKeyAccess   = "refused: this portal has no key access"
	msgNoLinkAccess  = "refused: this portal has no link access"
	msgCredPending   = "refused: this portal is pending; keys and links are made once it is active"
	msgKeyTTL        = "refused: --ttl is longer than the longest key life the admin set for this portal"
	msgKeysFull      = "refused: this portal has 16 keys; end one first"
	msgLinksFull     = "refused: this portal has 16 links; end one first"
	msgPoolFull      = "refused: the machine's grant holds 300 keys and links; end some first"
	msgGrantSize     = "refused: the machine's grant would be larger than its limit; end some keys or links first"
	msgGrantInvalid  = "refused: the machine's grant would not be valid; nothing was signed"
	msgLinkWindow    = "refused: a link of the machine expires more than seven days after this signing, as a clock set back makes; end it with portalgun link revoke"
	msgNoKeyID       = "refused: no key of this portal has that identifier"
	msgManyKeyID     = "refused: more than one key begins so; give more of the identifier"
	msgNoLinkID      = "refused: no link of this portal has that identifier"
	msgManyLinkID    = "refused: more than one link begins so; give more of the identifier"
	msgNoKeys        = "refused: this portal has no keys to end"
	msgNoLinks       = "refused: this portal has no links to end"
	msgKeyNotMade    = "the key was not made: the machine's grant did not reach the gateway, and nothing of the key was kept"
	msgLinkNotMade   = "the link was not made: the machine's grant did not reach the gateway, and nothing of the link was kept"
	msgKeyShown      = "The address is the key: it is shown this once and kept nowhere. Keep it out of logs."
	msgLinkShown     = "The address is the link: anyone who holds it can use it. It is shown this once and kept nowhere."
)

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

// listed returns the names of act that a grant lists entries for: its
// static and fixed names.
func listed(act []registry.Name) map[string]bool {
	out := map[string]bool{}
	for _, n := range act {
		if n.Kind != registry.KindWildcard {
			out[n.Name] = true
		}
	}
	return out
}

// listsCredentials reports whether a grant of the active names act, signed
// at now, lists any of creds.
func listsCredentials(act []registry.Name, creds []registry.Credential, now int64) bool {
	in := listed(act)
	for _, c := range creds {
		if in[c.Name] && !pruned(c, now) {
			return true
		}
	}
	return false
}

// grantPlan is one machine's grant as a signing makes it, measured, and what
// that signing does to the machine's credentials: the links it lists (each
// keeps the grant's serial as its since if it had none) and the credentials
// it prunes.
type grantPlan struct {
	payload       []byte
	links, pruned []string
}

// planGrant makes machine b's grant from its active names act and the
// credentials of its portals creds, in format format, for the gateway's
// tunnel name, with serial serial, signed at now and expiring at expires,
// and measures it: its payload in the one accepted spelling, which is what
// is signed. A grant in format 2 is good for credentials until
// grant.CredentialsUntil. A credential of a portal the grant does not list
// is left as it is. It returns the refusal instead when the grant would be
// larger than grant.MaxGrant, would not be valid, or would list a link that
// expires more than grant.CredentialWindow after now. It is pure.
func planGrant(b registry.Blue, act []registry.Name, creds []registry.Credential, format int, tunnel string, serial, now, expires int64) (grantPlan, string) {
	entries, wildcard, wildcardAccount := grantEntries(act, format == grant.NewestFormat)
	g := grant.Grant{
		Format: format, OldestFormat: grant.OldestFormat,
		Portal: b.Name, PortalKey: b.Pair.PortalKey, Tunnel: tunnel,
		Serial: serial, Signed: now, Expires: expires,
		Wildcard: wildcard, WildcardAccount: wildcardAccount, Entries: entries,
	}
	if wildcard != "" && b.OwnAuthority() {
		g.WildcardIssuer = b.WildcardAccount
	}
	if format == grant.NewestFormat {
		g.CredentialsUntil = grant.CredentialsUntil(now, expires)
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
			e.Keys = append(e.Keys, grant.Key{ID: c.ID, Hash: c.Hash, Expires: c.Expires, Payload: c.Payload})
			continue
		}
		if c.Expires-now > grant.CredentialWindow {
			return grantPlan{}, msgLinkWindow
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
	if g.LowestFormat() != format {
		return grantPlan{}, msgGrantInvalid
	}
	payload, err := g.MarshalAs(format)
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
	// most is how many of the kind one portal holds at most.
	most int
	// The fixed texts: the access missing, no room, no identifier and more
	// than one that matches, nothing to end, and the credential not made;
	// all ends every one, one ends one.
	noAccess, full, noID, manyID, noneToEnd, notMade, all, one string
	has                                                        func(grant.Mode) bool
}

var (
	keyKind = credKind{kind: registry.CredentialKey, word: "key", most: grant.MaxKeysPerPortal,
		noAccess: msgNoKeyAccess, full: msgKeysFull, noID: msgNoKeyID, manyID: msgManyKeyID,
		noneToEnd: msgNoKeys, notMade: msgKeyNotMade,
		all: "every key of %s ends when the machine receives the grant",
		one: "key %s of %s ends when the machine receives the grant", has: grant.Mode.HasKey}
	linkKind = credKind{kind: registry.CredentialLink, word: "link", most: grant.MaxLinksPerPortal,
		noAccess: msgNoLinkAccess, full: msgLinksFull, noID: msgNoLinkID, manyID: msgManyLinkID,
		noneToEnd: msgNoLinks, notMade: msgLinkNotMade,
		all: "every link and session of %s ends when the machine receives the grant",
		one: "link %s of %s ends with its sessions when the machine receives the grant", has: grant.Mode.HasLink}
)

// parseKeyNew reads `key new <portal> [--ttl <duration>|<days>d] [--payload
// <text>]`.
func parseKeyNew(rest []string) parsed {
	fs := newFlagSet("key new")
	ttl := fs.String("ttl", "", "")
	payload := fs.String("payload", "", "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 1 {
		return usageErr("")
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	var life int64
	if given["ttl"] {
		var err error
		if life, err = parseLife(*ttl); err != nil {
			return usageErr(msgKeyTTLUsage)
		}
	}
	if !grant.ValidPayload(*payload) {
		return usageErr(msgPayload)
	}
	name, p := pos[0], *payload
	return parsed{act: func(r *runner) int { return r.cmdKeyNew(name, life, p) }}
}

// parseLinkNew reads `link new <portal> [--ttl <d>] [--uses <n>] [--session
// <d>] [--idle <d>] [--payload <text>]`: the options of link.Options, each
// default when not given, and checked by its rules.
func parseLinkNew(rest []string) parsed {
	fs := newFlagSet("link new")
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
	return parsed{act: func(r *runner) int { return r.cmdLinkNew(name, o) }}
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
// with the access of the kind, and active. It returns the fixed refusal
// instead.
func (r *runner) credPortal(arg string, k credKind) (registry.Name, int, bool) {
	n, err := r.reg.GetName(arg)
	if err != nil {
		return registry.Name{}, r.regErr(err), false
	}
	if n.Kind == registry.KindWildcard || !k.has(n.Mode) {
		return registry.Name{}, r.fail(k.noAccess), false
	}
	return n, exitOK, true
}

// cmdKeyNew is `key new`: a key of portal arg that lives for life seconds
// (0: the portal's longest key life, or for ever when the admin set none),
// with payload.
func (r *runner) cmdKeyNew(arg string, life int64, payload string) int {
	n, code, ok := r.credPortal(arg, keyKind)
	if !ok {
		return code
	}
	if n.KeyMaxTTL != 0 && life > n.KeyMaxTTL {
		return r.fail(msgKeyTTL)
	}
	if life == 0 {
		life = n.KeyMaxTTL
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
		Made: now, Payload: payload}
	if life != 0 {
		c.Expires = now + life
	}
	route := ""
	if n.Route != nil {
		route = n.Route.Path
	}
	return r.makeCredential(n, c, keyKind, func() {
		r.say("https://%s/%s%s", n.Name, secret.Reveal(), route)
		r.warn("key " + c.ID + " of " + n.Name + " expires " + when(c.Expires))
		r.warn(msgKeyShown)
	})
}

// cmdLinkNew is `link new`: a link of portal arg with the options o, which
// are filled and valid.
func (r *runner) cmdLinkNew(arg string, o link.Options) int {
	n, code, ok := r.credPortal(arg, linkKind)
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
	return r.makeCredential(n, c, linkKind, func() {
		r.say("https://%s%s?t=%s", n.Name, link.Path, tok.Reveal())
		r.warn("link " + c.ID + " of " + n.Name + " expires " + when(c.Expires) + ", uses " + strconv.Itoa(c.Uses) +
			", sessions of " + (time.Duration(c.Session) * time.Second).String() + ", idle " + (time.Duration(c.Idle) * time.Second).String())
		r.warn(msgLinkShown)
	})
}

// makeCredential keeps c, a new credential of the active portal n, signs
// the machine's grant with it and pushes it, and only once the gateway has
// accepted that grant runs show, which prints the secret. In this order
// nothing is printed that is not in a signed grant the gateway took, and
// nothing is kept that was not printed: when the grant cannot be made, the
// push does not go through, or the gateway leaves the machine's grant out,
// the row is removed again and the secret is never shown. Everything the
// signing and the push print goes to standard error, so that the secret's
// line is the first and only line on standard output.
//
// Before anything is kept, the portal must be active, have room for one
// more of its kind, the machine's grant room for one more credential, and
// the grant with it must be one that can be signed (planGrant measures it).
func (r *runner) makeCredential(n registry.Name, c registry.Credential, k credKind, show func()) int {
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
	if err := r.reg.AddCredential(c); err != nil {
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
		return r.fail(k.notMade)
	}
	r.logAction(k.word + " new " + n.Name + " " + c.ID)
	show()
	return exitOK
}

// roomFor returns the refusal for adding c to machine b, or "": the
// portal's keys (or links) and the machine's credentials must have room for
// one more, and the machine's grant with c in it must be one that can be
// signed now. Only a registry failure is an error.
func (r *runner) roomFor(b registry.Blue, c registry.Credential, k credKind) (string, error) {
	creds, err := r.reg.Credentials(b.Name)
	if err != nil {
		return "", err
	}
	mine := 0
	for _, o := range creds {
		if o.Name == c.Name && o.Kind == c.Kind {
			mine++
		}
	}
	switch {
	case mine >= k.most:
		return k.full, nil
	case len(creds) >= grant.MaxCredentials:
		return msgPoolFull, nil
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
	_, why := planGrant(b, act, append(creds, c), grant.NewestFormat, "tunnel."+red.Zone,
		grant.NextSerial(sg.LastSerial, now), now, now+lifetime)
	return why, nil
}

// cmdCredList is `key list` and `link list`: one line for each credential
// of the kind, ascending by identifier, never its hash or its secret. A
// link's line has what the machine's newest report says of it, and a last
// line says how old that report is.
func (r *runner) cmdCredList(arg string, k credKind) int {
	n, code, ok := r.credPortal(arg, k)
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

// keyLine is a key's line in `key list`.
func keyLine(c registry.Credential) string {
	return c.ID + " made " + rfc3339(c.Made) + " expires " + when(c.Expires) + " payload " + shownPayload(c.Payload)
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
	n, code, ok := r.credPortal(arg, k)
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
