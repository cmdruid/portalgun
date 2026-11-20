# Proposal 4 (phase P): release, set, the wildcard portal, and the confined machine

Status: **proposal; nothing here is built. Revised after the independent
review of 2026-11-18** (`spike/phase-p-review.md`; what it changed is listed
at the end). The owner decided on 2026-11-18 to add `release` and `set` and
a confined, sockets-only blue as the default, and earlier (2026-11-16) the
outline of the wildcard portal (SPEC §14). This text designs all four from
the code on branch `followups` and asks the owner what only the owner can
decide. Examples use `example.test`, a machine `jail`, a gateway `edge`, a
service `notes`. Rules are numbered P-A1…, P-B1…, P-C1…, and D-1…D-15 for
P-D (by topic: program, network, system); a test that proves one carries
`// Proves SPEC §<n> ("Proposed for phase P"): <the rule>.` until the rule
moves into the specification.

## What the code does today (the ground this stands on)

- **Held back.** `Registry.RemoveName` (`internal/registry/name.go`) closes
  the open `history` row of an active static name or wildcard and upserts
  `held_back(name, portal_key, released, released_at)` with `released = 0`.
  `heldBackFrom` (name.go ~463) refuses the name to any other machine key
  while `released == 0`. Production code never sets `released`;
  `Registry.Release`, which does, is defined only in
  `internal/registry/helpers_test.go`. `ActivateName` deletes the row.
  `history` survives `machine rm`: it keeps the name, the machine's name,
  machine key, certificate key fingerprint and **account address** of each
  holding (`registry.go` ~148), with its start and end. The account address
  names its authority (`https://acme-v02.api.letsencrypt.org/acme/acct/…`).
  A wildcard's row holds the pair `pairFor` gave at activation; a wildcard
  may also have been issued under the machine's other account.
- **What the registry knows of certificates.** For each machine, the
  authority's CAA name and the account address (`blue.authority`,
  `blue.account`) and, after `issuer-account`, the second pair
  (`wildcard_authority`, `wildcard_account`). It does **not** know the
  certificate profile. A compromised machine chooses any profile its
  authority offers.
- **What the admin can look up itself.** `DoH.CAA` (`internal/admin/resolver.go`)
  returns the CAA records owned by a name, an empty list for a vouched
  "no records", `ErrNoSuchName` for a vouched name error,
  `ErrNotValidated` when the resolver did not vouch, `ErrAlias` for a CNAME.
  `ParseCAAValue` (`internal/admin/caa.go`) reads an issue value by RFC 8659.
- **Listing.** `list` (`cmdList`, `internal/admin/portals.go`) prints rows
  of the `name` table only. **Nothing prints a held-back name.**
- **A changed grant on blue** (`applyGrant`): `browserConns.sweep`
  (`conns.go`) closes connections whose `servedAs{ok, port, socket,
  access}` differs (not the route); `cutCredentials` cancels key requests;
  `Served.Keeps` ends a session whose `link.Session.Place` differs (stored
  in blue's links file); a request in flight keeps its `dest`.
- **Names on red** (`internal/red/state.go`): `file.routes` maps an exact
  server name to a machine key; `Grant.Lookup` (`internal/grant/lookup.go`)
  is an exact compare. An unknown name is closed before any limit counts it.
  Red reads only an entry's `name` and `kind`. The grant's `wildcard` field
  is used only for the DNS challenge (`file.challenges`). Per-name limits
  (`internal/red/limits.go`) are keyed by the full server name.
- **Challenges.** `challenge`, `challenge-withdraw` and `challenge-served`
  carry only the 43-character value. Red holds at most four values for a
  machine (`MaxChallengeValues`). A challenge from a machine whose grant has
  no wildcard closes the tunnel (`challengeValue`, `internal/red/dns.go`).
- **Certificates on blue.** `gate` (`checks.go`) refuses a handshake for any
  name `Grant.Lookup` does not find; `subjectOf`/`servedSubjects`
  (`wildcard.go`) give at most one wildcard subject; `chooseWildcardIssuer`
  picks its account from `wildcard_issuer`; `challengeSolver.Present`
  refuses any identifier but the grant's one wildcard. A `Host` other than
  the handshake's name is answered 421 (`proxy.go` ~118, ~268).
- **Red's memory and reconnections.** Each browser stream gets yamux's
  256 kB initial window, always granted; growth beyond it is bounded by
  `windowGrowthBudget` (64 MiB a session, `internal/tunnel/session.go`).
  Streams are bounded only by connections: 1,000 a machine
  (`defaultMaxPerPortal`), 2,000 in all (`defaultMaxConns`). Tunnel
  handshakes are limited to 64 at once, 4 a source; nothing limits how often
  one machine key comes up again (audit D2).

## P-A. `portalgun release <name>`

### The danger it guards

A held-back name may still have a valid certificate in the old machine's
hands. Given to a new machine, the name can then be served by the old one:
the gateway decides where each connection goes, so a hostile gateway (or
anyone on the path between visitor and gateway) plus the old machine's
certificate and key is a full interception of the new portal. The old
machine needs no grant for this, and a compromised one obeys none.

### What the admin can know, and what it uses

1. *The last grant.* It bounds what an **honest** machine does; a
   compromised machine ignores grants, so it is not used.
2. *The authority.* `history.account` names it. A **staging** directory's
   certificates are trusted by no browser: nothing to wait for. **Let's
   Encrypt production** issues at most 90 days on every profile it offers
   today (`shortlived` is about 160 hours). **Any other authority** is bound
   only by the Baseline Requirements cap, which depends on the issuance
   date: 398 days before 2026-03-15, 200 days from then, 100 days from
   2027-03-15, 47 days from 2029-03-15.
3. *The CAA record.* The zone's own record is `0 issue ";"`, so once the
   name's own records allow nobody, no authority may issue for it. An
   authority may rely on a CAA lookup up to eight hours old. This is the
   only thing the admin checks with its own lookup, and it is what makes the
   time bound sound.

So: **a released name is free once the admin has seen that no CAA record
at the name allows anyone, and the longest certificate the old holder's
authorities could have issued until then has run out by the admin's clock.**

### Rules

- **P-A1 (the command).** `portalgun release <name> [--accept-old-certificates]`.
  `<name>` is the full name exactly as `close` printed it: `notes.example.test`
  or `*.apps.example.test` (quoted for the shell). No short form. Usage
  errors (exit 2): no name, more than one.
- **P-A2 (what may be released).** The name must have a `held_back` row with
  `released = 0`, or `released = 1` and a later free time (P-A5). Refused,
  exit 1: "refused: this name is not held back" (no row; or released and
  already free); "refused: this name is registered; close it first".
- **P-A3 (the CAA check, never skipped).** The admin looks up, with the
  resolver of `verify` and the same vouching, the CAA records owned by the
  name, or for a wildcard by `<label>.<zone>`. It refuses unless **every
  record whose tag is `issue` or `issuewild` (in any letter case) has an
  empty issuer (`;`)**, or there is no such record. A record naming any
  account, the new holder's included, is refused: `accounturi` binds only an
  authority that enforces RFC 8657, and a machine may name any authority
  (audit D7). The new holder publishes its record after release (P-A8).
  An unreadable record counts as allowing. Fixed words:
  - "refused: a CAA record at the name still lets an authority issue for
    it; remove it, then release";
  - "refused: the name's CAA records could not be looked up, or the resolver
    did not vouch for them; nothing was changed" (failed, unvouched, alias).
  `--accept-old-certificates` does not skip this check.
- **P-A4 (the wait, by authority).** A pure function
  `registry.FreeFrom(accounts []string, from, at int64) int64` with
  `CAAReuse = 8 hours`, constants only (rule 4 of `AGENTS.md`: the time is
  the caller's `at`). For each account:
  - its host is a staging directory (`acme-staging-v02.api.letsencrypt.org`,
    or a host the build's table marks staging): free at `at`;
  - Let's Encrypt production (`acme-v02.api.letsencrypt.org`):
    `at + CAAReuse + 90 days`;
  - any other: the latest end of a certificate issued at any time `t` in
    `[from, at + CAAReuse]` under the cap in force at `t`: the maximum of
    `at + CAAReuse + cap(at + CAAReuse)` and, for each date the cap steps
    down inside that span, the moment before it plus the larger cap.
  The name is free at the latest over the accounts. **The accounts:** the
  newest `history` row's account and, for a wildcard, the other account of
  the machine of that row while the machine exists; for a wildcard whose
  machine is gone, the Baseline Requirements bound (as "any other"),
  because its second account is no longer known. `from` is that row's
  `from_time`. With the flag the name is free at `at`.
- **P-A5 (the record; no schema change).** `held_back.released` becomes 1
  and `released_at` the time **from which** the name is free. `heldBackFrom`
  takes the caller's time: a name is held back from machine key `k` at time
  `at` when a row exists, its `portal_key` is not `k`, and
  `released = 0 OR at < released_at`. `release` again with the flag on a
  name not yet free sets `released_at` to `at`; without the flag it is
  refused: "refused: this name is released already; it is free from
  <time>". `closeHolding` keeps resetting both columns. Schema stays 13.
- **P-A6 (what it prints).** Without the flag: `name <name> is released;
  another machine may have it from <time>` (with a staging account, `…
  released now`). With the flag: `name <name> is released now` and, on
  standard error, "the old machine may still hold a certificate for this
  name, valid until at most <time>; whoever holds that machine's keys, with
  the gateway or the network path, can serve this name in place of its new
  machine until then". One action line; nothing signed or pushed; exit 0.
- **P-A7 (listing held-back names).** `portalgun list --held` prints, for
  each `held_back` row by name: `<name> <machine of its last holding, or ->
  closed <time> held` or `… closed <time> free from <time>`. `list` without
  the flag is unchanged.
- **P-A8 (taking a free name).** Once free, `open --name` and `machine
  wildcard` accept the name for any machine and print the CAA record naming
  the new account, which `verify` requires.

### Code that changes

| Package | File, function | Change |
|---|---|---|
| `internal/registry` | `name.go`: `heldBackFrom` gains `at`; `AddNameWith`, `freeOfWildcard`, `AddWildcard`, `AddFixedWith`, `HeldBackFor` pass it | P-A5 |
| `internal/registry` | new `release.go`: `Release`, `HeldBack`, `LastHolding`, `FreeFrom` (pure) | P-A2, P-A4, P-A5, P-A7; `helpers_test.go` loses its `Release` |
| `internal/admin` | new `release.go`: `cmdRelease`, `caaAllowsNobody(recs) bool` (pure), `listHeld` | P-A1–P-A7 |
| `internal/admin` | `admin.go`, `usage.go`, `man/portalgun.1` | integrator |

**Formats:** none.

### Tests

- Registry, table: `heldBackFrom` for no row; same key; another key with
  `released = 0`; released with `at` before, equal to, after `released_at`.
  `FreeFrom`: staging; production; another authority with `from` before and
  after 2026-03-15 and `at` on each side of 2027-03-15; a wildcard with two
  accounts (the longer wins); a wildcard whose machine is gone. `Release`
  on no row, on a registered name, twice; `closeHolding` after a release.
- Admin, pure table for `caaAllowsNobody`: no records; `;`; issue naming an
  account (refused); issue naming the new account (refused); `issuewild`;
  `ISSUE`; unparseable; `iodef` only. One row per refusal.
- Admin with the fake resolver: refused while a record allows; refused
  unvouched; released with the time printed; the flag; `open --name` for
  another machine refused before the free time and accepted after (fake
  clock); `list --held`. Smoke: `release` against the stand-in resolver.

### What the gateway or a compromised machine can do

- The gateway: nothing new (`release` uses the admin's resolver, pushes
  nothing). The old machine, compromised: with the flag, serve the name
  with its old certificate until it expires, given a hostile gateway or path.
- **Accepted (written under §8):** an admin clock running ahead frees names
  early; Let's Encrypt's 90 days is its policy, not something the admin
  checks; a hostile DNS host or registrar can do all of this today.

## P-B. `portalgun set <portal> …`

### Form

```
set <portal> [--to <socket path | port>] [--route <METHODS>:<path> | --no-route]
             [--max-body <bytes>]
```

**`--to`, not a positional destination.** In `set` every change is
optional, so each is a flag; a second positional after a short portal name
(`set 8080 9090`) would read as two ports. The value is spelled and judged
exactly as `open`'s, by `parseDest`, with `open`'s words.

### Rules

- **P-B1 (what it keeps).** `set` changes only the destination, the route
  and the route's body of one static, fixed or unlisted portal, or (P-C) a
  wildcard portal's destination. It keeps the name, the access, the
  unlisted mark, the keys and links and their `since`, the state, the
  history and the certificate.
- **P-B2 (usage, exit 2).** At least one flag: "set needs --to, --route,
  --no-route or --max-body". "--route and --no-route go apart". "--route is
  given once". "--no-route takes no --max-body". `--to`, `--route`,
  `--max-body` with `open`'s words. `--open` and `--restricted` are not
  flags of `set`: access is changed by closing and opening (§5, decided).
- **P-B3 (the route).** `--route X` makes the route X, with the body given
  by `--max-body` or 1 MiB (`defaultMaxBody`). `--max-body` alone changes
  the body of the route held, refused when there is none: "refused: this
  portal has no route; give --route with --max-body". `--no-route` removes
  the route.
- **P-B4 (the portal argument).** Resolved as `close` resolves it (§9,
  "Short portal names", steps 1 to 3, no prefix step). A machine wildcard is
  refused: "refused: a machine's wildcard has no destination; set changes a
  portal".
- **P-B5 (the shared-destination rule).** A new destination is judged by
  `destFree` against every other portal of the machine, itself excluded.
- **P-B6 (nothing to change).** Every value equal to the one held: `portal
  <name> unchanged`, nothing recorded or pushed, exit 0.
- **P-B7 (pending portals).** Changed in the registry, nothing pushed:
  `portal <name> changed; it is pending until verify`.
- **P-B8 (active portals).** The change, its action line, then sign and push
  (exit 3 when the push is pending). It prints `portal <name> changed`, the
  new `list` line, then `accessNote` for the new destination.
- **P-B9 (what blue cuts).** *Every connection of the name is cut when its
  destination, route or body changes*: `servedAs` gains the route (path,
  methods, largest body). Blue cannot judge a request already forwarded or
  a WebSocket already upgraded against a new route; cutting all costs one
  reconnection per visitor and one field in one struct.
- **P-B10 (sessions and keys).** A destination change ends the portal's
  sessions (`Served.Keeps` on `link.Place`); links stay listed with their
  uses. A route or body change keeps sessions. Keys are **kept**, and they
  are the application's (owner, 2026-11-18): an application administers its
  own keys, so after `--to` the old service's bearer tokens reach the new
  one in `Authorization`. On a restricted portal, `set --to` prints on
  standard error, each line when it applies:
  - "every session of this portal ends when the machine takes the new
    grant; its links stay";
  - "<N> keys made for the old destination are now sent to the new one;
    remove those the new service must not see (key rm)".
  A grant in flight while keys change is settled by serials: blue takes the
  newest.
- **P-B11 (status).** `status` shows the new destination and its words from
  the first report made under the new grant, and the old ones until then,
  with the existing "holds grant serial …, but not the newest" line.

### Code that changes

| Package | File, function | Change |
|---|---|---|
| `internal/registry` | new `set.go`: `SetOptions(name, o NameOptions, at)` | P-B1, P-B5 |
| `internal/registry` | `wildcard.go`: `destFree(blue, o, except string)` | P-B5 |
| `internal/admin` | new `set.go`: `parseSet`, `cmdSet` | P-B2–P-B8, P-B10 |
| `internal/admin` | `admin.go`, `usage.go`, `man/portalgun.1` | integrator |
| `internal/blue` | `conns.go`: `servedAs` gains the route | P-B9 |

**Formats:** none.

### Tests

- Registry: `SetOptions` on each kind; refused on a machine wildcard; the
  shared-destination refusal both ways; keys and links survive.
- Admin, usage table: one row per P-B2 error; P-B3; P-B6; P-B7; P-B8 with a
  push; both lines of P-B10 (and neither on an open portal).
- Blue: a grant changing only the route closes the name's connections and an
  open WebSocket and keeps sessions; changing the socket closes connections
  and ends sessions; another name's route change leaves this name alone.
- e2e: change the route of a portal in use; the old WebSocket is cut, a
  request outside the new route gets 404 on a new connection.

### What the gateway or a compromised machine can do

- The gateway can withhold the new grant: for a restricted portal,
  credentials stop at the held grant's `credentials_until` (at most seven
  days); **for an open portal, the old destination and route serve until the
  held grant expires (at most 30 days).** `status` and `check` show it.
- A compromised machine serves what it likes already (§8).

## P-C. The wildcard portal

### What it is

One label of its own under the zone, `*.<label>.<zone>`, whose every name
one level down leads to one destination, the TLS server name and `Host`
passed through so the service routes by them. The first user is a
name-routing gateway for containers' web services, each with its own
authentication; it is open, blue reaches it on its Unix socket, and it
knows nothing of portalgun.

### Decisions and why

- **Command: `open`.** `portalgun open jail /run/router/http.sock --open
  --name '*.sites'` (the outline's spelling; `--wildcard sites` is Open
  question 3). It is a portal, so `close`, `verify`, `set --to`, `release`
  and `list` treat it as one.
- **A label of its own, never the machine wildcard's**: that label's
  unlisted names are protected by red refusing every name nobody holds.
- **More than one per machine, beside the machine wildcard**: one row each
  (each counts toward the 40 names), one grant entry each, one routing row
  each in red, one certificate each. **Challenge values carry no label and
  need none:** a DNS-01 value validates only its own order, of that
  machine's account, which CAA alone allows for those labels.
- **One label deep.** `a.b.<label>.<zone>` and `<label>.<zone>` are names
  nobody holds.
- **Open only.** A session belongs to one exact name (`link.Session.Name`,
  a `__Host-` cookie); links, the session limit, uses and `credIndex` are
  keyed by exact name. Keys would fit but the first user does its own
  authentication (Not built).
- **The certificate's account (Open question 1).** As specified the
  certificate comes from the machine's first account, staging unless
  `--production`, and **the first user is blocked**: browsers do not trust
  it. The recommendation is to extend the 2026-11-13 exception to this
  portal's label by name; then a wildcard portal takes `wildcard_issuer`
  as the machine wildcard does (P-C9), and the rule "a machine wildcard
  with an issuer holds unlisted portals only" stands unchanged. This must
  be decided before stage (ii) is built.

### Rules

- **P-C1 (open).** `--name '*.<label>'`: `<label>` one label, not reserved,
  lower case. Usage errors (exit 2): "a wildcard portal is open: give
  --open with --name '*.<label>'"; "--route does not go with a wildcard
  portal". Registry refusals (exit 1) as for a machine wildcard: "this
  wildcard is registered", "a static name has this label", the held-back
  refusal for `*.<label>.<zone>` and `<label>.<zone>`, the 40-names
  refusal, the shared-destination refusal. A static name refuses the label
  of a wildcard portal (`freeOfWildcard`).
- **P-C2 (records, verify, state).** Pending at `open`, which prints the
  three records of a machine wildcard (§5), the CAA record naming the
  account P-C9 chooses with `validationmethods=dns-01`, then `Next:
  portalgun verify '*.<label>.<zone>'`. `verify` applies the wildcard's
  checks. `close` prints the records to remove and holds it back; `release`
  applies.
- **P-C3 (the registry).** A new kind `wildport` in the `name` table's
  `CHECK`, with a destination, access `open`, no route. `pairFor` gives it
  the pair of the account P-C9 chooses. `namesHeld`, `destFree` and
  `setPendingOfBlue` count it. Schema 13 → 14.
- **P-C4 (the grant entry).** A new entry kind `wildcard`:
  `{"kind":"wildcard","name":"<label>.<zone>","access":"open","port"|"socket"}`,
  plus `"issuer"` as the grant's `wildcard_issuer` if Open question 1 is
  accepted. Rules in `grant_validate.go`, each with its refusal: one label
  under the zone, not reserved; not the grant's `wildcard` label; no static
  entry has that name; access `open`; no `route`, `unlisted`, `keys`,
  `links`; counted in `MaxNames`. Its name is one of the grant's claims
  (`claims()`), so `name-held` catches two grants holding one label.
  Grant format 4 → 5.
- **P-C5 (lookup).** `Grant.Lookup(n)`: an exact static or fixed entry,
  else a `wildcard` entry whose name is `n` with its first label removed;
  else nothing. One function for red's `file.lookup`, its victim sweep, and
  blue's `lookupServed`. `file.routes` gains `parents`.
- **P-C6 (red forwards unknown names).** Red forwards **any** name one label
  under a wildcard portal's label; the service answers or refuses. This is
  an exception to §8 standing rule 4, which is **Decided** text (see
  "Decided text this changes").
- **P-C7 (red's limits).** For a name matched by its parent, the limiter's
  name is the parent: the per-name 200 and per-name-source 20, and the
  challenge-handshake queues, count the whole label as one name. **Accepted
  and stated:** ten sources at 20 each fill the label, so one attacker with
  ten addresses can lock out every site under it; the limits are not
  raised. §11's table gains "Names under one wildcard portal: one name".
- **P-C8 (the DNS responder).** `install` adds each wildcard entry's
  challenge name to `file.challenges`; `anyWildcard` and `challengeValue`
  count any wildcard entry. A TXT question at any of a machine's challenge
  names gets that machine's values.
- **P-C9 (blue's certificates).** `servedSubjects` adds `*.<label>.<zone>`
  for each wildcard entry; `subjectOf` maps the entry to it;
  `challengeSolver.Present` accepts any wildcard subject of the grant in
  force. The account: the entry's `issuer` as `chooseWildcardIssuer` reads
  it if Open question 1 is accepted; otherwise the first account, whatever
  `wildcard_issuer` says.
- **P-C10 (blue's requests; connection reuse).** Every name under the label
  resolves to red and one certificate covers them all, so browsers coalesce
  HTTP/2 connections across the sites; answering 421 would cost each site a
  wasted request. **On a connection whose server name a wildcard entry
  matched, a request is accepted when its `Host` (lower-cased, without a
  port or with `:443`) is exactly one label under that same entry's name;
  that `Host` is forwarded.** It is safe because such a request reaches the
  same socket, under the same grant entry and the same access (open), that
  a new connection for that `Host` would reach, and red's limits are keyed
  by the label already (P-C7). **Every other case is unchanged:** for a
  static, fixed or unlisted entry, and for a `Host` outside the entry, a
  `Host` other than the server name is 421. `CONNECT` 405; upgrades other
  than WebSocket 400; `/.portalgun/` and credentials forwarded untouched.
  Connections are recorded by their server name; `set --to` cuts every name
  under the label (one entry).
- **P-C11 (what the service receives).** `Host`: the name asked, by P-C10.
  `X-Forwarded-For`: red's address for the client (a hostile gateway can
  forge it). `X-Forwarded-Proto: https`. No `X-Forwarded-Host`, no
  `X-Portalgun-*`, and every such header a client sent removed. The service
  routes by `Host`, refuses a host it has no site for, does not trust
  `X-Forwarded-For`, and takes a name as attacker-chosen within the label.
- **P-C12 (the report).** `served` gains an entry with `"wildcard":true`,
  named `<label>.<zone>`. `status` prints `serves *.<label>.<zone>: open,
  socket <path>, path <word>`. Report format 4 → 5.
- **P-C13 (list, check).** `list` prints `*.<label>.<zone> jail
  /run/router/http.sock open - - active - keys 0 links 0`. `check` applies
  a wildcard's findings.
- **P-C14 (`set`).** `set --to` applies; route flags are refused: "--route
  does not go with a wildcard portal".
- **P-C15 (red's memory, per machine; audit D2).** A wildcard portal lets
  anyone open streams to a machine under invented names, so red's memory
  is bounded per machine and in all. The tunnel's `budget` counts initial
  windows too (priority 255 no longer always granted):
  - **per machine 128 MiB** for all windows: today's growth budget
    (`windowGrowthBudget`, 64 MiB) plus 256 streams at the 256 kB initial
    window. A machine thus holds at most 512 streams with no growth, fewer
    when windows have grown, below `defaultMaxPerPortal` (1,000);
  - **in all 512 MiB**: `defaultMaxConns` (2,000) streams at 256 kB;
  - `MemoryMax=1G` on `portal-red.service`, as blue's unit has.
  A stream whose initial window cannot be reserved is not opened: the
  browser connection is closed and counted as the per-machine limit
  (`portal`). The numbers rest on code reading; a hostile-blue test in
  `internal/red` measures that the 513th unread stream is refused.
- **P-C16 (reconnections, per machine; audit D2).** Red accepts tunnels
  for one machine key in a burst of 4 (`defaultMaxTunnelHandshakesPerSource`),
  then one every 15 seconds (`internal/tunnel`'s `defaultHandshakeTimeout`);
  a tunnel over the rate is closed after the
  handshake, before any grant is sent or a tunnel displaced, counted, and
  logged once a minute. Blue's own backoff (1 s, doubling to 60 s,
  `internal/blue/reconnect.go`) stays inside it.

### Cookies

Every site under the label is same-site with every portal of the zone.
**Blue's own session cookie is safe**: it is `__Host-portalgun.session`
(`internal/link/link.go` ~42), no `Domain`, `SameSite=Lax`
(`internal/blue/linkpath.go` ~380), and the origin rule lets only top-level
GET navigations from siblings through (`internal/link/origin.go` ~55–80); a sibling can neither plant nor read it. **What
remains:**

- A **service** on a restricted portal of the zone that sets a cookie of
  its own without the `__Host-` prefix can have it shadowed or fixed by any
  site under the label setting `Domain=<zone>`. Blue does not alter a
  service's traffic (decided 2026-11-12).
- Any site there can fill the cookie jar and so sign visitors out of every
  portal of the zone, as a sibling can today.
- The containers' sites can do the same to each other under the label.

The condition for accepting this is Open question 2.

### Code that changes

| Package | Files | Change |
|---|---|---|
| `internal/grant` | `grant.go` (`KindWildcard`, `Format` 5), `grant_validate.go`, `lookup.go`, `pushed_open.go` (`claims`), report `served` | P-C4, P-C5, P-C12 |
| `internal/red` | `state.go`, `serve.go`, `limits.go`, `dns.go`, `portal.go` (P-C16) | P-C5–P-C8, P-C16 |
| `internal/tunnel` | `session.go` (`budget`, `span`) | P-C15 |
| `internal/blue` | `checks.go`, `wildcard.go`, `certs.go` (`certRoute`), `proxy.go` (P-C10), `report.go`, `socket.go` | P-C9–P-C12 |
| `internal/registry` | `registry.go` (schema 14), `wildcard.go`, `blue.go` (`pairFor`) | P-C1, P-C3 |
| `internal/admin` | `portals.go`, `sign.go`, `wildcard.go`, `commands.go`, `check.go`, status | P-C1, P-C2, P-C13, P-C14 |
| `internal/admin/host/portal-red.service` | `MemoryMax=1G` | P-C15 (integrator) |

### Tests

- grant: a row for every P-C4 rule; `Lookup` for an exact name, a name
  under the entry, a deeper name, the label itself, capitals and a trailing
  dot; `claims` with two grants holding one label; the fuzz tests re-seeded
  at format 5.
- red: any name under the label routes; deeper and the label close with
  nothing sent; 201 names under one label hit the per-name limit; dropping
  the entry closes every name; values at both challenge names; P-C15's
  refusal at the budget and in all; P-C16's fifth reconnection closed and
  the old tunnel not displaced.
- blue: any name under the label gets the label's certificate (Pebble);
  deeper refused; **a request for a sibling `Host` on the same connection
  is forwarded with that `Host`; a `Host` outside the label is 421; a
  static entry still answers 421**; the account per P-C9.
- registry and admin: P-C1's errors, one row each; records; `verify`;
  `list`, `status`; `close` holds it back.
- e2e: two names on one wildcard portal whose service echoes `Host`;
  Browsers: two names in one browser, one connection, no 421.

### What the gateway or a compromised machine can do

- **The gateway** can send any name under the label to blue; the service
  sees an invented `Host` (already attacker-chosen). It sees every name
  visited. It answers the challenge, which gets it nothing (CAA).
- **A visitor** can open connections to unlimited invented names, bounded
  by the label's 200 (20 a source), the machine's limits and P-C15. A
  service that does expensive work for an unknown host pays for it.
- **A compromised machine**: certificates for every name under its labels.
  **A compromised container site**: the cookie exposures above.

### Not built, deliberately

Links or keys on a wildcard portal; routes on one; deeper names; a
certificate for each name; a list of the service's sites in portalgun;
`X-Forwarded-Host`; a higher per-name limit for a label; the label on the
Public Suffix List; changing access with `set`.

## P-D. The confined machine

**Decided by the owner (2026-11-18):** "we should be able to run
`portal-blue` in a restricted mode where it is socket-only, and is heavily
restricted from system resources", and then: "The restricted mode should be
default, with port binding requiring an explicit flag." The owner also
asked: "Can `portal-blue` get its DNS from `portal-red` instead of the
host?" And standing: "we should use established, well-maintained libraries
for all critical parts of our codebase".

The first wildcard portal's machine is the admin host itself, a trusted
workstation with other services on loopback, so a compromised blue there
must reach its one service socket and nothing else of the host. Two layers:
what the program refuses to do, and what the system does not let it do;
and a check, at start, that the system layer is really there.

### Measured

On a real private machine (systemd 252, a KVM guest), by the coordinator:
its resolver is an RFC 1918 address, so with private ranges denied **name
resolution fails**; `IPAddressDeny=any` with one `IPAddressAllow=` public
address reaches that address and nothing else; `PrivateUsers=yes` shows
other accounts' files as 65534; **`SocketBindDeny=any` did not stop a
bind**; `InaccessiblePaths=/run/dbus` works.

On the review's host (systemd 255), in a `systemd-run --user` unit,
`IPAddressDeny=any` stopped nothing: `man systemd.resource-control` says
these settings "will have no effect" where eBPF is unavailable. **The
network confinement can be absent without a word.** Hence D-14.

### Every use of the network or of a bind in blue today

| Use | Where | After P-D |
|---|---|---|
| The tunnel to `tunnel.<zone>:443`, or `run --dial` | `portal.dial`, `internal/blue/portal.go` ~286 | dialled **by address** (D-11) |
| The authority, in `run`: every ACME request, renewal information included | certmagic's `ACMEIssuer`, its own `http.Client` (certmagic v0.25.6 `acmeissuer.go` ~258–297) | kept; **`HTTPProxy` set to the gateway's CONNECT relay** (D-12) |
| `HTTPS_PROXY` from blue's environment | certmagic's default `HTTPProxy` is `http.ProxyFromEnvironment` (`acmeissuer.go` ~259–262) | replaced by D-12's function; the environment is no longer read |
| The authority, in `setup` and `wildcard-issuer` | `authorityHTTPClient`, `internal/blue/setup.go` ~938 | kept, direct: commands run before any tunnel exists, outside the unit |
| DNS (the Go resolver) | for both of the above | **none in `run`** |
| A service on a port: `127.0.0.1:<port>` | `dialLoopback`, `proxy.go` ~891 | only with `--allow-ports` (D-2) |
| A service on a socket, through `/proc/self/fd/<n>` | `internal/sockpath` | kept |
| **The held loopback port**: `127.0.0.1:0`, bound, never listening | `holdPort`, `hold.go`; `newMagic`, `certs.go` ~233 | **removed** (D-5) |
| certmagic's TLS-ALPN solver: listen on `ListenHost:AltTLSALPNPort`, else dial it | `robustTryListen`, `solvers.go` ~716–800 | given a descriptor: **no bind, no dial** (D-5) |
| OCSP | `ocsp.go` ~177 would use `http.DefaultClient` | off (`DisableStapling`, `certs.go` ~291); stays off |
| DNS-01 propagation, CAA self-checks, CRLs | certmagic | none: `challengeSolver` has no `Wait`; no other dial outside `solvers.go` |
| The alarm program | `internal/notify` (exec), inside the unit | must be local (D-15) |

### Rules: the program

- **D-1 (the default is confined).** `portal-blue setup` makes a machine
  whose portals lead to sockets only. `--allow-ports` is the one explicit
  loosening of what blue serves. `config.json` gains `"allow_ports"` and
  `"host_confines"` (D-14), always written: **config format 2 → 3**, riding
  P-C's cut; a state directory of format 2 is refused ("the state directory
  is of another version of portalgun; nothing was changed"). `setup` again
  with another choice refuses as with another invite. No command changes
  either: set up again.
- **D-2 (the pairing string carries both).** `portalgun-pair.` gains
  `"allow_ports"` and `"host_confines"`; **pairing format 1 → 2**.
  `machine add` records them in `blue.allow_ports` and `blue.host_confines`
  (schema 14). Blue enforces its choice itself (D-3); a machine that hides
  `--allow-ports` only loses ports; one that claims it falsely gets grants
  it refuses, which `check` shows. `machine list` gains `ports` or
  `sockets-only`, and `unconfined` when `host_confines` is false.
- **D-2a (pasted lines from standard input; audit D6).** `machine add` and
  `issuer-account` no longer take the pairing string or the account line
  as an argument: each reads exactly one line from standard input (at most
  2,048 bytes, as the parsers already bound it; anything after the line is
  refused), as `key add` reads a key. The shell no longer runs first on
  text a machine's terminal wrote. Usage, help and the manual change with
  pairing format 2.
- **D-3 (blue refuses the whole grant).** A blue without `allow_ports`
  adds rule 11 after §4's ten: an entry leads to a port: "leads to a port,
  and this machine takes sockets only". The **whole** grant is refused, as
  every refusal is today (a grant is one signed set); counted,
  `last_refusal`, alarm `refused grant`, the previous grant stays in force.
  The reason joins the report parser's list: report format 5.
- **D-4 (no loopback dial).** Without `allow_ports` the forwarder has no
  dialer for ports: the connect word `failed` with no system call.
- **D-5 (no bind, ever; certmagic's issuer kept).** For every machine,
  `--allow-ports` or not, blue never calls `bind` on an `AF_INET` or
  `AF_INET6` socket. `ACMEIssuer` stays (with its renewal information and
  the renewal order's `replaces` field, which certmagic sets only for its
  own issuer: `config.go` ~1070, `acmeissuer.go` ~485). Its TLS-ALPN
  solver is given a descriptor instead of a port:
  - At start, blue creates an `AF_UNIX` stream socket, binds it to a fresh
    path in its state directory, listens, and **unlinks the path**; nobody
    can then connect to it. (It never listens unbound: Linux would autobind
    an abstract name others can reach.) `ListenHost` is `fd/<n>` for its
    descriptor `n`; `AltTLSALPNPort` any value. certmagic's
    `robustTryListen` parses `fd/`, duplicates `n` and wraps it with
    `net.FileListener` before any `net.Listen` or dial (`solvers.go`
    ~735–763); its challenge server accepts on a socket nobody reaches, and
    challenges are answered as today by `Config.GetCertificate`
    (`handshake.go` ~79), through the tunnel.
  - **The guard.** If `n` is not a listening stream socket,
    `net.FileListener` fails and `robustTryListen` calls `ln.Addr()` on a
    nil listener: a panic (`solvers.go` ~756). Blue therefore holds the
    listener for the life of the certificate source, closes it only after
    certmagic is stopped, checks `SO_ACCEPTCONN` on `n` before building the
    issuer (failing start with "the challenge listener is not a listening
    socket; nothing was started"), and a test at the pinned version runs
    Present → CleanUp → Present and asserts the descriptor still listens.
    A certmagic upgrade must keep that test green (rule 9: the plan pins).
  - `holdPort`, `hold.go`, the standard-log filter in `bluecmd.go` ~292
    for certmagic's "address already in use" warning, and SPEC §5's held
    port sentence all go.
- **D-6 (the admin refuses first).** For a machine without `allow_ports`,
  `open <machine> <port>` and `set --to <port>` are refused, exit 1:
  "refused: this machine takes sockets only; it was set up without
  --allow-ports". The registry applies the rule in `AddNameWith`,
  `AddFixedWith`, `AddWildcardPortal` and `SetOptions`.

### Rules: the network

Blue resolves exactly two kinds of name today: the gateway's and the
authority's host. With the gateway dialled by address (D-11) and the
authority reached through it (D-12), **blue resolves nothing in `run`**,
which answers the owner's question: yes, and better than asking red for
addresses, since the unit can then allow one address only. The host's
resolver is refused as an option: on the measured machine it needs a hole
into exactly the ranges the confinement closes.

- **D-11 (the gateway by address).** `install-blue.sh --gateway-address
  <address>` writes `/etc/systemd/system/portal-blue.service.d/gateway.conf`
  with `IPAddressAllow=<address>`, an empty `ExecStart=` (a drop-in must
  reset it first), and `ExecStart=… run --dial <address>:443`. **One
  literal of one family**; no repeated `--dial`. The name blue expects stays
  `tunnel.<zone>`, and the statement still proves the gateway. When the
  gateway moves address, the operator edits that drop-in on each machine;
  until then `check` shows the machine disconnected.
- **D-12 (the CONNECT relay on red's port 80).**
  1. **Blue.** `ACMEIssuer.HTTPProxy` is a function returning, per request,
     `http://<machine key>:<m>.<signature>@<gateway address>:80`, the address
     taken from `--dial`. Go's transport then dials the gateway by address,
     sends `CONNECT <host>:443` with `Proxy-Authorization: Basic …` built
     from the URL's user information, and does TLS end to end with the
     authority, verified by WebPKI (or `--authority-roots`). The pool keys
     connections by the whole proxy URL, so a new minute's credential opens
     a new connection. The function refuses (and the request fails) for a
     host not in the grant in force's `authorities`.
  2. **The bytes signed.** Ed25519 with the machine's tunnel key over the
     ASCII bytes `portalgun-relay|<host>|<m>`, with `<host>` the CONNECT
     host exactly as sent (lower case, no port, no trailing dot) and `<m>`
     the decimal unix minute (`floor(unix seconds / 60)`: digits only, one
     to ten, no leading zero), no newline. The user name is the machine key
     in the pushed file's spelling; the password is `<m>`, a dot, and the
     unpadded base64url signature (86 characters). The minute is sent so
     that red checks it before any signature work and then verifies exactly
     one signature.
  3. **What red checks, cheapest first**, each refusal a fixed word, `407`
     or `403`, the connection closed: the request is `CONNECT`, its target
     `<host>:443` and nothing else, at most 8 KiB with the port-80 header
     timeout (`redirect.go`); the user name is a machine key in the pushed
     file whose grant is in force; `<host>` is in that grant's
     `authorities`; the credential's `<m>` with `|<m> − red's minute| ≤ 5`
     (the 300 s of `clockSlack`), else `407 minute`; only then the one
     signature check. Port 80's per-source and total connection limits bound
     what those checks cost; there is no per-machine pace of checks, which
     would let anyone who knows a machine's key delay its renewals. CONNECT is handled before port 80's rule
     against credentials over plain HTTP. **Replay** of a captured header
     within those minutes is accepted: it gives the replayer a pipe from the
     gateway to a listed authority, which it can open itself, and spends the
     machine's relay budget (denial, which a path attacker has anyway). No
     nonce is stored.
  4. **The allow-list** is admin-signed: the grant's `authorities`, derived
     by the admin from `blue.account` and `blue.wildcard_account` (at most
     two, valid names, ascending; grant format 5, riding P-C). It protects
     red's host from machines; blue does not depend on it (WebPKI).
  5. **Red's dial rule.** Red resolves the host with its own resolver and
     dials through `net.Dialer.Control`, which judges **the address
     actually connected** (no gap for DNS rebinding or Happy Eyeballs) and
     refuses: loopback, unspecified, private (RFC 1918, `fc00::/7`),
     link-local, CGNAT `100.64.0.0/10`, multicast, documentation and
     benchmarking ranges, IPv4-mapped, NAT64 `64:ff9b::/96` and
     `64:ff9b:1::/48`, 6to4 `2002::/16`, Teredo `2001::/32`, and red's own
     addresses. One pure function, a table row per range; the e2e world
     passes a rule that admits loopback for Pebble.
  6. **Limits, per machine:** 4 relays open at once, 64 opened an hour, 10
     seconds to connect, 60 seconds idle, 10 minutes in all, 4 MiB each way;
     at most 8 CONNECTs from one source address waiting for their headers
     (`defaultMaxWaitingPerSource`). Relays are counted apart from browser
     connections; a refusal never touches the tunnel.
  No tunnel protocol change, no yamux stream, no issuer of blue's own.
- **D-13 (what the authority sees).** Every machine's ACME traffic from the
  gateway's address. The review's reading of Let's Encrypt's limits (about
  20 requests/s per address on nonce, account and order endpoints; 300 new
  orders per account per 3 hours; 50 certificates per registered domain per
  7 days; 5 duplicates per 7 days; 5 failed authorizations per identifier
  per account per hour) is far above one gateway's few machines. Accounts
  are made at `setup`, from the machine's own address. A hostile gateway
  gains nothing: it already sees renewal timing and can already fail
  validations.
- **D-14 (the start-up self-test).** Before anything starts, `portal-blue
  run` makes three non-blocking TCP connects to port 443: `192.0.2.1`
  (TEST-NET-1, never allowed), `[2001:db8::1]`, and `[::ffff:192.0.2.1]`
  on an `AF_INET6` socket. Confinement holds when the IPv4 and mapped
  connects fail with `EPERM` and the IPv6 one with `EPERM` or
  `ENETUNREACH` (a host with no IPv6 route). Anything else, a connect in
  progress above all, means the unit does not confine the network:
  - a machine set up normally **refuses to run**: "the unit does not
    confine the network; nothing was started" (exit 1, logged, alarm);
  - a machine set up with `--allow-unconfined` (`host_confines:false`,
    D-1, D-2) runs, prints "the unit does not confine the network; running
    because this machine was set up with --allow-unconfined" once, and
    reports `"network":"unconfined"`, which `status` prints and `check`
    raises as a finding until the machine is set up again.
  *Why refuse:* confined is the default and loosening is explicit; a
  unit whose filter silently does nothing (an unsupported kernel, a user
  manager, a hand-edited unit) must not pass for confined. *Why a setup
  flag, not a run flag:* the admin learns of it through the pairing string
  before the first grant, and a run flag could be added to a unit by
  anyone who edits it. The probe works with or without
  `allow-ports.conf`. Until stage (iii) the probe runs and reports only.
- **D-15 (the alarm program under confinement).** The program runs inside
  the unit with blue's network: none but the gateway. Alarms must be
  local: write a line to a file under the state directory or to a socket
  in a bound directory, and let the host forward it (a path unit). A
  program that mails or posts fails; blue logs "the alarm program did not
  run to a good end" (`bluecmd.go` ~339), which is the only trace.
  `deploy/README.md` and `man/portal-blue.1` say so; spike S-E shows
  whether the owner's program needs changing.

### Rules: the system

- **D-7 (one unit, confined; the loosening a drop-in).** Hard cut:
  `deploy/portal-blue.service` becomes the confined unit and is the only
  one. A machine set up with `--allow-ports` needs
  `deploy/portal-blue.service.d/allow-ports.conf` with
  `IPAddressAllow=127.0.0.1/32`, which opens every service on `127.0.0.1`
  to blue: what ports mean (§6, "Ports").
- **D-8 (the directives).** Kept from today's unit: `User=portal-blue`,
  empty `CapabilityBoundingSet=` and `AmbientCapabilities=`,
  `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
  `PrivateDevices`, the kernel protections, `ProtectControlGroups`,
  `ProtectClock`, `ProtectHostname`, `RestrictNamespaces`,
  `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`,
  `MemoryDenyWriteExecute`, `RestrictAddressFamilies=AF_INET AF_INET6
  AF_UNIX`, `SystemCallArchitectures=native`, `UMask=0077`, `MemoryMax=1G`.
  Added, stage (ii) unless marked:

  | Directive | What it stops |
  |---|---|
  | `IPAddressDeny=any` (stage iii); `IPAddressAllow=` only in `gateway.conf` and `allow-ports.conf` | every address but the gateway's. D-14 checks it |
  | `SocketBindDeny=any` (stage iii) | carried, **not relied on** (measured not enforced); D-5 keeps blue from binding |
  | `ProtectProc=invisible`, `ProcSubset=pid` | other processes' command lines; spike S-3 shows `/proc/self/fd` still serves |
  | `TemporaryFileSystem=/run:ro`, `BindReadOnlyPaths=<socket directory>` (D-9) | every socket under `/run` but the granted directory's |
  | `InaccessiblePaths=-/run/dbus -/var/lib/portalgun -/etc/portalgun` | D-Bus and the admin directory, by name |
  | `SystemCallFilter=@system-service` and `~@privileged @resources @mount @debug @obsolete`, `SystemCallErrorNumber=EPERM` | privileged calls (checked with the existing load tests under the unit, stage ii) |
  | `TasksMax=256`, `LimitNOFILE=8192` | thread bombs; descriptors past 1,000 streams, 1,000 service connections and the walks |
  | `PrivateIPC=yes`, `RemoveIPC=yes`, `KeyringMode=private`, `DevicePolicy=closed` | System V IPC and keyrings |

  **Not added: `PrivateUsers=yes`**: other accounts' files read as 65534,
  which makes `internal/sockpath`'s owner judgement meaningless.
  `PrivateNetwork` is out: blue needs the gateway.
- **D-9 (the socket directory, stable across restarts).**
  `install-blue.sh --socket-dir /run/router` writes `sockets.conf` with
  `BindReadOnlyPaths=/run/router`, once per directory. **Rule: a bound
  directory must be the same directory for blue's whole run.** The bind
  pins the directory's inode at blue's start; a service with
  `RuntimeDirectory=` (and no preserve) deletes and re-creates it on every
  restart, and blue then sees a deleted, empty directory until blue itself
  restarts (measured by the review in a user namespace; S-B on the admin
  host). Re-creating only the socket inside the same directory works. So:
  - the directory is made by a `.socket` unit's `ListenStream=` (the first
    recipe in `deploy/README.md`, unchanged), by **tmpfiles.d**, or by
    `RuntimeDirectory=` with `RuntimeDirectoryPreserve=yes` and blue's unit
    ordered after the service (`restart` is not enough: a stop and start
    removes it);
  - `install-blue.sh --socket-dir` refuses a directory that some unit names
    as a `RuntimeDirectory=` without `RuntimeDirectoryPreserve=yes`
    (checked with `systemctl show -P RuntimeDirectory`), with "refused: a
    unit makes this directory again at each start; blue would lose it (see
    deploy/README.md)";
  - **blue's word.** When the walk finds the socket missing and the bound
    directory's link count is 0 (it was removed), the path's word is
    `directory replaced`, which `status` prints; restarting blue or fixing
    the service clears it.
  - **The existing ACL recipe changes** (`deploy/README.md`, "a program
    that binds its own socket"): `RuntimeDirectory=<svc>`,
    `RuntimeDirectoryMode=0750` and the directory's `setfacl` go; a file
    `/etc/tmpfiles.d/<svc>.conf` makes the directory at boot with its ACL,
    and the socket's ACL stays an `ExecStartPost=`:
    ```
    # /etc/tmpfiles.d/<svc>.conf
    d  /run/<svc>  0750 <svc> <svc> -
    a+ /run/<svc>  -    -     -     - u:portal-blue:x
    # the service's unit
    User=<svc>
    ExecStartPost=+/usr/bin/setfacl -m u:portal-blue:rw /run/<svc>/<svc>.sock
    ```
    The directory then passes blue's rule as before (root of `/run`, owner
    `<svc>`, mask `r-x`, not group- or other-writable). The README says
    why, and that the old recipe leaves a confined blue with `directory
    replaced` after the service's first restart.
  The read-only mount does not stop `connect` (S-3 confirms). A grant
  naming a socket outside every bound directory gets `missing`; `open` and
  `set --to` print the drop-in line to add.
- **D-10 (DNS).** None in `run`; `/etc/resolv.conf` may dangle, unread.

### What a compromised blue can still do

- Connect to the granted socket and any other socket in the bound
  directories that `portal-blue` may write, and act as any visitor of that
  service.
- Reach the gateway and, through it, the authority hosts its grant lists,
  within D-12's limits; obtain certificates for its own names (§8).
- Read and change its own state directory.
- **Abstract Unix sockets.** Any process in the host's network namespace
  can connect to one (an X11 server's `@/tmp/.X11-unix/X0`), and no unit
  directive stops it short of `PrivateNetwork`. Landlock's scope does, on
  Linux 6.12 and later; it is deferred (Not built).
- Not: loopback, the LAN, the tailnet, the internet, other `/run` sockets,
  other processes in `/proc`, a listening socket of its own, the admin
  directory, devices, `sudo`; and, on a host that cannot enforce the
  network rules, it does not run unless set up to.

### What protects the signing key on the same host

The admin directory is private to root or the admin's account (§7);
`portal-blue` has no capabilities and no way to gain one; D-8 also hides
the directory by mount, and the SSH agent socket is hidden by
`ProtectHome`, `PrivateTmp` and the empty `/run`. A kernel exploit from
blue takes the host and the key: §8's accepted "Root on the private
machine" now means root on the admin host. The TPM signer (`--signer tpm`)
removes the copyable key; `PrivateDevices` keeps `/dev/tpmrm0` from blue.

### Code that changes

| Package or file | Change |
|---|---|
| `internal/blue/certs.go`, `hold.go` (deleted), new `relayproxy.go` | D-5, D-12 blue's side (`HTTPProxy`, the signature) |
| `internal/blue/setup.go` | `--allow-ports`, `--allow-unconfined`, `configFormat` 3 |
| `internal/blue/checks.go` (or `accept.go`), `proxy.go`, `report.go`, `socket.go` | D-3, D-4, D-14's report field, `directory replaced` |
| `internal/bluecmd` | the flags, D-14's probe, usage, `man/portal-blue.1`; the log filter goes |
| `internal/red` (new `relay.go`, `redirect.go`, `limits.go`) | D-12 red's side: parse, check, dial rule, limits |
| `internal/grant` | `authorities` (format 5), D-3's reason, report `network` |
| `internal/pairing` | `AllowPorts`, `HostConfines`, `Format` 2 |
| `internal/registry` | `blue.allow_ports`, `blue.host_confines` (schema 14), D-6 |
| `internal/admin` | D-6, D-2a (standard input), `machine list`, `authorities` in `sign.go` |
| `deploy/portal-blue.service`, `portal-blue.service.d/allow-ports.conf`, `install-blue.sh`, `README.md` | D-7–D-11, D-15 |
| `test/e2e/units_test.go` | the directives by name |

### Tests

- blue: setup with and without each flag writes it; setup again with
  another refuses; a sockets-only blue refuses a port grant, reason exact,
  the old grant kept; **no `AF_INET` bind anywhere in `run`** (a seam over
  socket creation counts binds); a name of its own gets its certificate by
  TLS-ALPN against Pebble through a test CONNECT relay with nothing bound;
  the `fd/` guard (Present → CleanUp → Present; a non-listening descriptor
  fails start, never panics); the proxy function refuses an unlisted host;
  the signature's bytes against a fixed vector; D-14 with a probe seam
  (EPERM, in progress, ENETUNREACH on v6 only); `directory replaced`.
- red: CONNECT table: not CONNECT, wrong port, unknown key, unlisted host,
  minute out of window, bad signature, each refused with its word and the
  tunnel untouched; a fifth at once, a 65th an hour; the dial rule, a row
  per range, judged in `Control`; idle, life and byte limits. Fuzz the
  CONNECT request parser and the credential (rule 2); `make check-slow`.
- pairing: both fields, one spelling, fuzz re-seeded at format 2.
- registry and admin: D-6, one row each; `authorities` from both accounts;
  `machine add` and `issuer-account` from standard input (a second line
  refused, an argument refused as usage).
- units: `units_test.go` asserts each D-8 directive and the absence of
  `PrivateUsers`; `make units` verifies the unit and drop-ins.
- On a real host (`test/smoke/real-confined.sh`, new): blue serves a socket
  and renews through the relay; from inside the unit's properties,
  connecting to `127.0.0.1`, a LAN address, a public address other than the
  gateway's, and the D-Bus socket fails; `ss -ltnp` shows nothing of blue.

## Decided text this changes, for the owner's sign-off

AGENTS.md rule 1: none of these is changed without the owner's explicit
yes (Open question 7).

1. **SPEC §4, "Signed grants" (Decided), ~line 140:** "Red uses a grant for
   two things only: whose tunnel to accept, and which names lead to whom."
   D-12 adds a third: which authority hosts red relays to for the machine.
2. **SPEC §8, standing rule 4 (Decided by the owner 2026-11-13):** "Red
   refuses whatever it is able to see is not granted." P-C6 makes red
   forward names the admin granted as a label, not one by one.
3. **SPEC §5, "Certificates" (under Decided), ~line 476:** "To keep the
   certificate library from opening a listener, blue holds one loopback
   port, bound and never listening, while it runs; without it blue does not
   run." D-5 replaces it with the unlinked Unix listener.

## Formats, and setting machines up again

| Stage | Grant / report / pushed file | Registry | Blue's config | Pairing | Machines set up again |
|---|---|---|---|---|---|
| (i) P-A, P-B | no | no (schema 13) | no | no | no |
| (ii) P-C + P-D's fields | format 5: `wildcard` entry, `authorities`, D-3's reason, report `served` and `network` | schema 14: `wildport`, `blue.allow_ports`, `blue.host_confines` | format 3 | format 2 | **yes, once** (§15) |
| (iii) P-D's network | no | no | no | no | no |

Stage (iii) adds a request red parses (D-12's CONNECT) between programs
upgraded together; it is not a versioned format. Tunnel protocol stays 1.

## Order of work

Three stages, each shippable. Within a stage, steps in one row run in
parallel and own different files. The integrator alone edits
`internal/admin/admin.go`, `internal/admin/usage.go`, `man/`, `go.mod`,
`test/e2e`, `test/smoke`, `deploy/`, `internal/admin/host/` and
`docs/SPEC.md` (AGENTS.md rule 9). Model tiers follow the project's
routing: **haiku** to locate code and inventory callers, **sonnet** to
implement from this text, **opus** for security-sensitive code and every
review. Each brief names: the files owned, the rules (by number) with
their `// Proves` comments, the tests listed above for them, and the gate:
the inner gate after each edit, the slice gate
(`go test -race -count=1 ./internal/<pkg>/`, and 10 s of each changed
fuzz test) at the end, reporting that command's output. Agents run package
tests only; the integrator runs the full gates once per stage.

### Stage (i): P-A and P-B, no format change

| Step | Agent | Owns | Builds | Review |
|---|---|---|---|---|
| 1a | sonnet | `internal/registry`: `name.go`, new `release.go`, `helpers_test.go` | P-A4 (`FreeFrom`), P-A5, `HeldBack`, `LastHolding` | opus: `FreeFrom` against the cap dates |
| 1b | sonnet | `internal/registry`: new `set.go`, `wildcard.go` (`destFree`) | P-B1, P-B5 | no |
| 1c | sonnet | `internal/blue/conns.go` | P-B9 | opus, short: the cut on a route change |
| 2a | opus | `internal/admin`: new `release.go` | P-A1–P-A3, P-A6, P-A7 (after 1a) | opus: the CAA rule |
| 2b | sonnet | `internal/admin`: new `set.go` | P-B2–P-B8, P-B10 (after 1b) | no |
| 2c | integrator | dispatch, usage, man pages, SPEC §5, §8 (P-A's accepted exposures), §9 | `make check`, `make smoke`, `make browsers` | — |

**The owner can then:** release a held-back name safely (`list --held`,
`release`), and change a portal's destination or route in place.

### Stage (ii): one cut — P-C, P-D's fields, the unit's non-network layer

Before it: Open questions 1, 2, 3 and 7 answered; spikes S-B and S-3 run.

| Step | Agent | Owns | Builds | Review |
|---|---|---|---|---|
| 3 | opus | `internal/grant` | P-C4, P-C5, format 5 (`wildcard`, `authorities`, D-3's reason, `served`, `network`) | **yes**: lookup and claims are what red and blue trust |
| 3p | sonnet | `internal/pairing` | D-2 (format 2) | opus, short: one spelling, fuzz |
| 4a | opus | `internal/red` | P-C5–P-C8, P-C16 (after 3) | **yes**: forwarding unknown names, the limiter key, reconnections |
| 4t | opus | `internal/tunnel/session.go` | P-C15 | **yes**: the budget at every priority |
| 4b | sonnet | `internal/blue` (all but `conns.go`, `certs.go`'s issuer setup) | P-C9–P-C12, D-1, D-3, D-4, D-14 probe reporting only, `directory replaced` (after 3) | **yes**: account choice, `Present`, P-C10's `Host` rule |
| 4c | sonnet | `internal/registry` | P-C3, D-2, D-6, schema 14 (after 3p) | no |
| 5 | sonnet | `internal/admin` | P-C1, P-C2, P-C13, P-C14, D-2a, D-6, `authorities` (after 3, 4c) | opus, short: D-2a |
| 5u | integrator (brief written by sonnet) | `deploy/`, `units_test.go`, `portal-red.service` | D-7, D-8's stage (ii) rows, D-9 (README recipe, `install-blue.sh` refusal), `MemoryMax=1G` | opus: the unit against S-B and S-3 |
| 6 | integrator | e2e, smoke, browsers, SPEC (incl. cookies, P-C7's accepted lockout), the cut-over | `make check`, `make check-slow`, `make smoke`, `make browsers`; existing load tests under the unit's syscall filter; `real-wild.sh` with a wildcard portal | opus, whole stage: hostile gateway, hostile visitor, compromised blue |

A haiku agent first lists every caller of `Grant.Lookup`, `file.routes`,
`servedSubjects` and `pairing.Format`, with paths and lines, for briefs 3,
4a, 4b and 3p. **Lost until stage (iii):** network confinement; a
compromised blue on the admin host still reaches loopback, the LAN and the
tailnet. **The owner can then:** serve the first user's wildcard portal
(trusted only if Open question 1 is accepted), set up machines that take
sockets only, and add them without pasting into the shell.

### Stage (iii): P-D's network, no format change

Before it: spikes S-A, S-C, S-D and S-E run.

| Step | Agent | Owns | Builds | Review |
|---|---|---|---|---|
| 7a | opus | `internal/blue/certs.go`, `hold.go` (deleted), new `relayproxy.go`; `internal/bluecmd` | D-5, D-12 blue's side, D-14's refusal, the log filter removed | **yes**: the guard, the signature, the host check |
| 7b | opus | `internal/red`: new `relay.go`, `redirect.go`, `limits.go` | D-12 red's side, fuzz targets | **yes**: red must not become an open relay or a scanner of its own network |
| 7c | integrator | `deploy/` (`IPAddressDeny`, `SocketBindDeny`, `gateway.conf`, D-15 text), `units_test.go`, `real-confined.sh` | D-7, D-8's stage (iii) rows, D-11, D-15 | opus: the unit, read against S-C |
| 8 | integrator | the full gates, `real-confined.sh` on the admin host, SPEC | as stage (ii) | opus, whole phase |

**Open design points for stage (iii)** (stage (ii) security review,
findings 4 and 8; not decisions):

- `IPAddressDeny=` does not stop abstract Unix sockets: they are not IP,
  and blue's unit allows `AF_UNIX` and must (its socket destinations).
  `PrivateNetwork=` would hide them but is impossible, since blue dials
  out to its gateway. What could: Landlock's scope for abstract Unix
  sockets (`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`, kernel 6.12), which blue
  would apply to itself at start; or a seccomp rule refusing `connect` to
  an abstract address (one whose `sun_path` begins with a zero byte),
  which needs a filter that reads the address, beyond what
  `SystemCallFilter=` expresses. Which, and what blue does where neither
  is there, is open.
- The relay's allow-list must not be a grant's `authorities` as derived
  from account addresses the machine supplied in its pairing string: a
  machine could list `localhost`, a name on the gateway's own network or
  a host its attacker runs. The admin derives `authorities` only from a
  fixed table of known authorities (Let's Encrypt's production and staging
  hosts; built in stage (ii), `registry.KnownAuthorityHost`) or, later, a
  list the operator gives; and the gateway still refuses every address
  that is not public, judged on the address it connects to, whatever the
  list says.

7a and 7b share no file. **The owner can then:** run blue on the admin host
reaching only its socket directory and the gateway, with no listener of its
own, and a start that refuses when the host does not enforce this. The
bind is gone with 7a alone, if (iii) stops there.

## Spikes before implementation (yes or no, exact commands)

- **S-A** (dev host; before 7a). Does the `fd/` path work at the pinned
  certmagic, and does blue then hold no TCP listener? In a scratch copy of
  `certmagic@v0.25.6`, with the review's `zz_fd_test.go`: `go test -run
  TestFDListenHost -v` (re-run here 2026-11-18: passes). Then blue built
  with D-5 on Pebble: `ss -ltnp | grep portal-blue` (expect empty) and
  `ss -xlp | grep portal-blue` (expect only unnamed unix listeners).
- **S-B** (admin host, as root; before 5u). Does a socket directory
  re-created by `RuntimeDirectory=` disappear for blue (expect yes), and do
  tmpfiles.d and `RuntimeDirectoryPreserve=yes` keep it (expect yes)?
  1. `systemd-run --unit=t-svc -p RuntimeDirectory=router python3 -c 'import socket,time;s=socket.socket(socket.AF_UNIX);s.bind("/run/router/s");s.listen();time.sleep(600)'`
  2. `systemd-run --unit=t-blue -p TemporaryFileSystem=/run:ro -p BindReadOnlyPaths=/run/router sleep 600`
  3. `systemctl restart t-svc`
  4. `nsenter -t $(systemctl show -P MainPID t-blue) -m sh -c 'ls -la /run/router; stat -c %h /run/router'` (expect empty, link count 0)
  5. Repeat with `-p RuntimeDirectoryPreserve=yes` on t-svc, and with a
     tmpfiles.d line and no `RuntimeDirectory=` (expect the socket listed).
- **S-C** (admin host, as root, a system unit; before 7c). Is
  `IPAddressDeny` enforced, and is a denied connect `EPERM` for IPv4, IPv6
  and mapped addresses?
  `systemd-run --wait --pipe -p IPAddressDeny=any -p IPAddressAllow=<gw> python3 -c 'import socket;[print(a,socket.socket(socket.AF_INET6).connect_ex(a)) for a in [("::ffff:127.0.0.1",22),("::1",22),("<host GUA>",22),("2001:db8::1",443)]];print(socket.socket().connect_ex(("192.0.2.1",443)))'`
  Expect 1 (`EPERM`) for each (or 101 for `2001:db8::1` with no IPv6
  route). In a `--user` unit the same gives no `EPERM` (measured).
- **S-D** (a real machine and the gateway; before 7a/7b). Does Let's
  Encrypt staging issue for a name of its own and for a wildcard through a
  CONNECT relay on the gateway's port 80, under the unit's IP filter?
  Today's blue already honours `HTTPS_PROXY` (certmagic's default
  `HTTPProxy`), so: run a throwaway CONNECT proxy on the gateway's port 80
  allowing only `acme-staging-v02.api.letsencrypt.org:443`, then
  `systemd-run --wait -p IPAddressDeny=any -p IPAddressAllow=<gw> -p
  Environment=HTTPS_PROXY=http://<gw>:80 portal-blue run --state … --dial
  <gw>:443` with a staging machine, and check `status` for both
  certificates.
- **S-E** (admin host). Does the owner's alarm program need the network?
  `systemctl cat portal-blue`, then the configured program under
  `systemd-run --wait --pipe -p IPAddressDeny=any <program> <<<'test alarm'`
  (exit 0 and the alarm delivered: no change; otherwise D-15's local
  form).
- **S-3** (admin host). Does `connect` through `/proc/self/fd/<n>` to a
  socket in a `BindReadOnlyPaths=` directory succeed, and does the walk give
  `ok`, under `TemporaryFileSystem=/run:ro`, `ProtectProc=invisible` and
  `ProcSubset=pid`?

## Decided by the owner (2026-11-18)

These were the open questions; the owner answered each. Where an earlier
section of this document says otherwise, this section stands.

1. **The wildcard portal's production certificate: yes.** The exception of
   2026-11-13 is extended to the wildcard portal's label by name. The owner:
   "I want to use the `hive` subdomain for the wildcard." (The label is the
   owner's choice at `open`; examples here keep `sites`.)
2. **Cookies: accepted.** The owner: "Yes, accept for now." Stated under §8
   as written in P-C: blue's own sessions are not exposed; the condition is
   that no restricted portal in the zone runs a service that sets cookies
   of its own without the `__Host-` prefix.
3. **The spelling is `--wildcard <label>`**, not `--name '*.<label>'`: no
   shell quoting. `list` and `close` still print and take
   `*.<label>.<zone>`. Every use of `--name '*.<label>'` above reads
   `--wildcard <label>`.
4. **A host that cannot enforce the network rules: blue refuses to run**
   unless it was set up with an explicit flag. The owner asked for a better
   name than the draft's; it is **`--allow-unconfined`**, beside
   `--allow-ports`. Every use of `--allow-unconfined` reads so.
5. **Red's memory and reconnections (P-C15, P-C16): yes**, in stage (ii).
6. **Pasted lines from standard input (D-2a): yes**, in stage (ii).
7. **A bearer token on two machines stays refused** (built with the audit's
   fixes; it reverses the phase O rule). The owner: "Keep."
8. **The Decided text this changes: approved** (§4 "two things only", §8
   rule 4, §5's held port).

## Risks the review should attack

- **P-A4's table of authorities.** A staging host misclassified frees a
  production name at once; the table is code, one row per host, tested.
- **P-C10's `Host` rule.** Red and blue must agree exactly on which names an
  entry covers (capitals, a trailing dot, a port, the label itself); a
  `Host` accepted outside the entry is a request served under the wrong
  grant entry.
- **P-C15's budget.** A stream refused at its initial window must close
  cleanly in yamux, never wedge the session.
- **D-5's guard.** Any certmagic upgrade can change `robustTryListen`; the
  pinned test is the only warning.
- **D-12's credential.** Red verifies only after the cheap checks; a flood
  of CONNECTs with valid-looking user names must not cost a signature check
  each beyond the per-source limit.
- **D-14's probe.** A kernel or systemd that returns another errno for a
  filtered connect makes every confined machine refuse to start; S-C
  records the errno on the admin host.
- **The confined unit on the admin host**: one kernel exploit from blue is
  the signing key; weigh the TPM signer before the first wildcard portal.

## What the review changed

- P-D's premise was false: certmagic's `ACMEIssuer` needs no AF_INET bind
  (`ListenHost: "fd/<n>"`) and reaches the authority through a proxy
  (`HTTPProxy`). Blue's own issuer, tunnel protocol 2, the `relay`
  messages, repeated `--dial` and the day-long load spike are gone; the
  relay is a CONNECT handler on red's port 80, authenticated per request.
- An own issuer would have lost the renewal order's `replaces` field.
  certmagic panics on a descriptor that is not listening: D-5 guards it.
- A socket directory re-created at a service's restart vanishes for blue:
  D-9's rule, the `directory replaced` word, and the ACL recipe moved to
  tmpfiles.d.
- The unit's network filter can be silently absent: D-14's self-test.
- The wildcard portal's certificate would be staging, blocking the first
  user: Open question 1, decided before stage (ii).
- CAA: a record naming any account no longer passes `release`; the wait is
  by authority (staging none, Let's Encrypt 90 days + 8 hours, the Baseline
  Requirements by issuance date), and `history` does hold the account.
- HTTP/2 connections coalesced across a wildcard portal's sites are served,
  not answered 421.
- The cookie condition is about services' own cookies, not blue's. The
  relay's dial rule runs in `Dialer.Control`; NAT64, 6to4, Teredo refused.
- The alarm program loses its network under the unit: D-15.
- `set --to` warns that the portal's keys now reach the new service.
- P-C6, the held port and §4's "two things only" are Decided text: listed
  for sign-off. P-C7's label-wide lockout is accepted and stated.
- The audit's D2 and D6 are folded into stage (ii). Three stages; P-D's
  formats ride P-C's one cut; the spikes are S-A…S-E and S-3.
- Stage (i)'s security review: P-A3's CAA check became RFC 8659's walk to
  the relevant record set, from the name up to the zone's apex.
- Stage (i)'s security review: P-A4's wait is classed by the authority
  published in the holding's record and its account together, not the
  account's host.
- Stage (i)'s security review: every holding's window ends at the release,
  not at its own close.

## What building it changed

- D-9's drop-in is `sockets.conf`, one file for all the `--socket-dir`
  flags of an install (given, they replace its list), not a file for each
  directory.
- P-C15b (2026-11-19). Raising `MemoryMax` to 2 GB for tiny frames' worst case was refused by the owner: "2GB seems excessive. We shouldn't hog memory from the system because of the potential for a 'worst case' attack, that is a silly approach to cyber defense. I think this can be handled in a much better way. Please investigate further."
  Built instead: each end's budget counts what its streams hold beyond their windows (buffer rounding, bookkeeping, bytes of ended streams), at most an eighth more, resetting the streams that hold most; reset streams let go of their buffers; writes go in pieces that waste at most an eighth.
  Bounds, `MemoryMax=1G` unchanged: 144.25 MiB a machine and 576 MiB + 512 KiB a tunnel at red, 330.25 MiB at blue (SPEC §8, "Tiny frames"; §11, "Unread frames").
- D-12 (2026-11-20): the credential carries its minute (password `<m>.<signature>`), so red refuses a stale minute (`407 minute`) before any signature work and checks one signature; a credential without it is refused. Red's own addresses, which the relay never dials, include the address given with `--listen-dns` (the host's public address, on no interface behind a one-to-one NAT).
- D-14 (2026-11-20): the self-test is one UDP datagram to 192.0.2.1:9 and one to [2001:db8::1]:9, not three TCP connects: on a real machine (systemd 252, cgroup v2) a TCP connect to a denied address was MEASURED to time out (its SYN dropped), not fail with EPERM, so it cannot tell confined from unanswered; a denied UDP send fails at once with EPERM.
- D-11 (2026-11-20): `run --dial <IP:port>` is required and is the relay's address too (the same IP on port 80). The drop-in `gateway.conf` does not replace `ExecStart=`: it sets `IPAddressAllow=` (one address of each family at most) and `PORTAL_BLUE_DIAL`, which the unit's own `ExecStart=` puts after `--dial`, so that a drop-in for `--alarm` composes with it; the unit asserts the drop-in and so fails closed without it.
- D-12.1 (2026-11-20): a credential is reused for the same host for up to 3 minutes (`relayReuse`, `internal/blue/relayproxy.go`), so the transport's kept connection carries a burst of orders; a new minute does not by itself open a new connection, as the text above says.
- D-12.6 (2026-11-20): the per-source number is port 80's, not a separate one of 8: a relay keeps its port-80 connection's place, so at most 10 relays are open from one source, beside the machine's 4 and 64 in all (SPEC §11).
- The unit sets nothing of `ExecStart=` in a drop-in: its own `ExecStart=` ends `--dial ${PORTAL_BLUE_DIAL}`, and `gateway.conf` sets that variable, so that a drop-in that replaces `ExecStart=` to add `--alarm` composes with it (D-11 above).
- The relay's test ports are test-only: `red.Config.RelayTest` and `bluecmd.Options.RelayPort` are set by test worlds, never by a flag or an environment variable, and the production configuration cannot reach them.
- D-14 (2026-11-20): the refusal of an unconfined host has its own exit status, 3, which the unit lists in `RestartPreventExitStatus=` so that systemd does not start it every 2 s; the self-test's outcome is logged in one line before "service started".
