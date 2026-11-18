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
