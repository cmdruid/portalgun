# Proposal 3: open or restricted, and keys as bearer tokens

Status: **proposal; the owner's decisions of 2026-11-18 are recorded, the
rest is to be reviewed.** It changes the access part of proposal 2
(`cli-2.md`), which is built and not yet installed. Nothing here is built.
Examples use `example.test`, a machine `jail`, a service `notes`.

## What the owner decided (2026-11-18)

- A portal is **open** (no authentication) or **restricted** (some
  authentication is required). A restricted portal has an access list of
  **keys** and **links**, both added with `portalgun`. Magic links work as
  they do.
- **A key appears in the request as a bearer token**
  (`Authorization: Bearer <key>`), not in the path. Path keys are dropped.
- **An application may issue its own keys**, and the admin adds them to the
  portal's list. "Both the application and `portal-blue` check the keys in
  the same format." "If the application is ever compromised, and issues API
  keys to an attacker, that attacker still cannot add the keys to
  `portalgun` unless they are the portalgun admin."
- **portalgun has no opinion on a key's form**: "Different applications
  implement API keys differently. Keep `portalgun` agnostic." A key must be
  at least 32 characters ("32 character limit is fine").
- A key is given to `portalgun` at a prompt or on standard input, or **read
  from a file**; never on the command line.
- **portalgun can still make a key** for an application that has none.
- A client that cannot send the header uses a magic link, or the portal is
  open and the application does its own authentication.
- The limit on keys is to be **raised considerably** ("300 is a very low
  number").
- Being able to end a key from either side (the application at once,
  portalgun by a grant) is wanted.
- The route restriction that exists stays as an **optional** feature.

## The model

- **Open portal**: blue forwards everything. (Today's `public`.)
- **Restricted portal**: blue forwards a request only if it carries a live
  session of one of the portal's links, or `Authorization: Bearer <key>`
  where the key is on the portal's list. Anything else gets blue's own
  refusal and never reaches the service. A restricted portal with an empty
  list serves no one.
- An unlisted portal is always restricted (an unlisted name is not a
  credential).
- The four access words (`public`, `link`, `key`, `link+key`) become two
  states and a list.

### A key

- Any string of 32 to 512 bytes of visible ASCII with no spaces (what can
  travel as a bearer token). portalgun does not interpret it.
- The grant lists, for each key: an identifier portalgun makes, the tagged
  hash of the key, an optional expiry. No payload: an application that
  issues its own keys knows whose they are.
- **Blue passes `Authorization` through untouched**, so the application
  checks the same token itself. It also sets `X-Portalgun-Key: <identifier>`
  as now, for a service that has no check of its own.
- The scheme word is matched without regard to case; exactly one
  `Authorization` header; the token compared by its hash, as now.

### What a weak key costs (for the review to weigh)

The grant passes through the gateway, which the owner does not trust, and
lists each key's hash. With keys portalgun made (256 random bits) a hash is
useless. With keys an application made, a hash is only as strong as the key:
a 32-character key that is a word list or a timestamp can be guessed from
its hash by the gateway, offline. The length floor is the only check
portalgun makes; the manual says a key must be random, and `key add` says so
each time. A slow hash is not affordable on every request.

### Links

Unchanged: made with `portalgun link new`, exchanged in a browser into a
session. A link is for a person with a browser. It does not serve a program
that can only be given a URL: the exchange needs a page and a cookie. Such a
program needs an open portal and the application's own check, or a header.

### The route

Optional, and no longer tied to keys: `--route <METHODS>:<path>` on a
restricted or open portal narrows what blue forwards (methods, one path, the
body's largest size). Without it blue forwards any path, since no key has to
be cut out of it.

### What goes

- The key as the first part of the path, the rewriting of the path, the
  rule that a declared body length is required for key requests (kept only
  where a route sets a largest body).
- The special handling of a browser's cross-site requests on a portal with
  both ways in, and the sandbox headers on answers to key requests: a
  browser never sends a bearer header by itself.
- `--key <METHODS>:<path>` on `open`, the words `key` and `link+key`.
- A key's payload and `X-Portalgun-Payload` for keys (links keep theirs).

## The commands

```
portalgun open <machine> <socket path | port> [--open | --restricted]
     [--name <label>[.<wildcard label>]] [--route <METHODS>:<path>] [--max-body <bytes>]
portalgun key add <portal> [--file <path>] [--ttl <duration>|<days>d]
portalgun key new <portal> [--ttl <duration>|<days>d]
portalgun key list <portal> | key revoke <portal> <id> | key revoke <portal> --all
portalgun link new|list|revoke …                       unchanged
```

- `open` makes a restricted portal unless `--open` is given; `--open` needs
  `--name`.
- `key add` reads the key from the file, else from standard input, else
  from a prompt with no echo; it stores only the hash and prints the
  identifier. `key new` makes 256 random bits, prints the token once, alone
  on standard output.
- Both are a push, as now.

## Limits

Keys without payloads are about 160 bytes each in a grant. The proposal:
raise the largest grant so that a machine holds **2,000 keys and links**
together (to be measured: the grant, the gateway's stored file, the tunnel's
largest message, and what one `key add` costs when the whole file is sent
again), with no smaller limit for one portal beyond that. The review is
asked for the numbers and for a different shape if this one does not hold
(for example the keys of a machine in a part of their own, sent only when
they change).

## What it changes for the first consumer

Its own bearer token becomes the portal's key: the owner adds it with
`key add`. It then needs no binding of tokens to identifiers, no mode
without a token, and no check of who connects on its socket. What is left
for it is moving its socket.

## Order of work, if accepted

1. An independent reading of this proposal before any code.
2. The grant (states, key entries, limits), blue's check, the admin's
   commands, the tests and manuals; reviews as a hostile visitor and a
   hostile gateway; the gates.
3. The cut-over on the machines, once, for proposals 2 and 3 together.

## The owner's answers (2026-11-18, second round)

- A program that can neither send a bearer token nor use a browser's
  confirmation page is not a case to serve: "I won't be dealing with
  programs that are unable to authenticate with a bearer token or a browser
  confirmation page."
- The exposure of a weak application-issued key to the gateway is
  understood and accepted: "I am a big boy. I understand the risk here." No
  machinery is to be added for it: the tagged hash and the 32-character
  floor stand, and the manual says a key must be random.

## Changes after the independent review (2026-11-18) — these override the text above

Rules are numbered O-n for the implementers; a test that proves one carries
`// Proves SPEC §6 ("Proposed for phase O"): <the rule>.`

- **O-1 (the hash stays plain).** The review recommended a keyed hash
  (a secret for each machine, sealed to blue in the grant, so that listed
  values are useless to the gateway even for weak keys). The owner had
  already accepted the risk and asked for no machinery; at about 200 lines,
  a change to pairing and a secret in the registry, it is not built. The
  grant lists the tagged SHA-256 of the key, as now.
- **O-2 (the bearer token is judged first).** A request on a restricted
  portal with a valid bearer token is forwarded, and the rules for
  browsers' cross-site requests do not apply to it. Otherwise it goes
  through the session path. A token that is malformed or not listed gets
  exactly the answer a request with no credential gets. With both a valid
  token and a session, the token wins: blue sets only `X-Portalgun-Key` and
  removes its cookie.
- **O-3 (parsing).** Exactly one `Authorization` header line; its value is
  the scheme `Bearer` in any letter case, one or more spaces, a token of 32
  to 512 bytes each in 0x21 to 0x7E, and nothing after. Anything else
  (another scheme, two lines, a token out of bounds) is no key; the request
  is judged by session, and when it is forwarded for another reason the
  header passes to the service as it came. Only `Bearer` ever counts. The
  header is never logged.
- **O-4 (the refusal).** A request with no credential on a restricted
  portal gets the one refusal blue gives today for no session (the 401 and
  its page), with `WWW-Authenticate: Bearer` added and never any other
  scheme. A CORS preflight is refused like any request without a
  credential: a restricted portal cannot be called by scripts of another
  origin (a service meant to be is open, with its own credentials).
- **O-5 (what dropping the old defences rests on).** The cross-site rule
  for keys and the sandbox headers on answers to key requests protected
  link sessions from a holder of a key in a URL. A browser never attaches
  a bearer header by itself, so both go, provided that: only `Bearer`
  counts (O-3); answers are still cleaned of blue's own cookie and headers;
  blue's session cookie is still removed from forwarded requests.
- **O-6 (`Authorization` and who made the key).** Each key in the grant says
  whether portalgun made it. For a key the application made (`key add`) the
  header passes to the service untouched, so the application checks the same
  token. For a key portalgun made (`key new`) blue removes the header: the
  service has no use for it, and on a port another local account could
  otherwise collect it. Blue sets `X-Portalgun-Key: <identifier>` for both.
- **O-7 (the gateway's port 80).** A request there that carries an
  `Authorization` header is answered 403, whatever the name, never
  redirected: the token has crossed the network in clear and the client
  must fail loudly. The rule about names that take keys goes.
- **O-8 (WebSockets).** Allowed with a bearer token on a portal without a
  route. Ending the key cuts them, as built. Each holds one of the name's
  places for requests in flight while it is open; the manual says so.
- **O-9 (two states).** `open` and `restricted` replace the four access
  words everywhere: the grant, the registry, the commands, `list`, `status`,
  the shared-destination rule (an open portal never shares a destination
  with a restricted one), the port warning (printed for a restricted portal
  on a port). Keys and links are allowed only on a restricted portal. An
  unlisted portal is never open. `/.portalgun/` is reserved on every
  restricted portal from the start, whatever its list holds. `open` with
  neither `--open` nor `--restricted` makes a restricted portal and says
  that it serves no one until a key or a link is added.
- **O-10 (the route).** Kept, optional, on any portal:
  `--route <METHODS>:<path>` with `--max-body` (only with `--route`). It
  binds every forwarded request on the portal, whatever the credential,
  links' visitors included; it is judged after the credential and after
  `/.portalgun/`, so a visitor without a credential cannot probe it. On a
  routed portal the rules stay as built (the path compared byte for byte
  and forwarded as compared, the declared length required, the largest
  body, no upgrades, the override headers removed). Without a route blue
  forwards any path and method. The key is never in the path: the splitting
  of a key out of the request target and the rewriting of the path go.
- **O-11 (limits, measured by the review).** A key in the grant is 95 to
  about 125 bytes. A machine's grant may hold 2,000 keys, with no smaller
  number for one portal, and separately 300 links, 16 for one portal.
  `MaxGrant` becomes 512,000 bytes and the tunnel's largest message
  720,000; what follows `MaxGrant` follows by itself. Keys and links are
  not pooled. The worst case is measured in a test.
- **O-12 (`key add`).** It reads at most 4 KiB: from `--file` (refused
  unless a regular file of the user's own that group and others can
  neither read nor write), else from standard input when that is not a
  terminal (one line only), else from a prompt without echo. Exactly one
  line ending is removed; anything outside 0x21 to 0x7E, a length under 32
  or over 512, is refused in words that give the bounds and never the
  input. The same key twice on one machine is refused, naming the
  identifier it has (the registry is the admin's own). The key goes
  nowhere but into its hash: not the registry, the recorded actions, any
  output or error. It prints the identifier.
- **O-13 (`key new`).** Makes 256 random bits; prints the token alone on
  standard output, the identifier and warnings on standard error; shown
  once, kept nowhere; nothing shown that was not signed and accepted,
  nothing kept that was not shown, as built.
- **O-14 (gone).** A key's payload and `X-Portalgun-Payload` for keys;
  `--key-max-ttl` (every key is the admin's own act, and `--ttl` on
  `key add`/`key new` sets a life); `--key`, `--link`, `--public` on `open`;
  the words `public`, `link`, `key`, `link+key`.
- **O-15 (the registry).** Schema 12 was never installed: it changes in
  place. `upgrade-registry` maps an old registry's modes (`open` stays
  open; `link`, `key` and `link,key` become restricted) and drops what goes.
- **O-16 (sessions).** A link's sessions record the portal's state; all end
  at the cut-over, which ends every key and link anyway.

Settled by the main session where the review left a choice, for the owner
to overrule: the same key may not be listed twice on one machine (O-12),
as the registry and the grant already require; link limits stay as they
are; a route binds link visitors too.

## The owner's answers (2026-11-18, third round) — these override the text above

- "All of these changes are good."
- **`--ttl` stays an option for keys, and a generated key has a life by
  default.** (This replaces O-14's "every key is the admin's own act" only
  in that a default now exists; `--key-max-ttl` on a portal still goes.)
- **The command is `key generate`, not `key new`.**
- **A hard cut: "No legacy code or fallback code."**

Taken by the main session until the owner says otherwise: the default life
of a generated key is 90 days, and `--ttl never` makes one without an
expiry; a key given with `key add` has no expiry unless `--ttl` is given
(its life is the application's to manage); `link new` becomes
`link generate` to match; `upgrade-registry` is kept for the one cut-over
of the installed machines and deleted, with blue's and red's handling of
old files, in the step after it.

## The owner's answers (2026-11-18, fourth round) — these override the text above

- The default life of a generated key is 90 days ("90 days is fine");
  `link new` becomes `link generate` ("Yes").
- **No upgrade path.** "Don't worry about setting up the machines from
  scratch. That is fine." `upgrade-registry` is deleted, with every piece
  of code that exists only to read what an older build wrote (O-15 is
  replaced by this). A registry or a state directory of another version is
  refused in one fixed sentence and never read. The installed machines are
  set up again from nothing.
