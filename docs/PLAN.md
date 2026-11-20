# Implementation plan

> **A record of phases A to O.** This plan is kept as the record of how the work went, with its
> status table, and is not rewritten. Where it cites sections of the specification by their old
> numbers or headings ("Proposed for phase N", "The reviews of phase B", …), they are in
> `docs/history/SPEC-through-phase-O.md`; `docs/history/section-map.md` maps them to the new text.
> New work is planned from `docs/SPEC.md`, §14 ("Not built, and decided").

This plans the building of what the specification describes (`SPEC.md`).

- Part 1 settles six points the security review left for the plan. All six
  are decided and are in the specification.
- Part 2 details phase A, which is deliverable 2 (§15): the thinnest
  working whole, for one static name on one fixed port.
- Part 3 lays out the phases, and how progress and decisions are kept.
- Part 4 is the testing strategy.
- Part 5 says which work goes to which model.
- The status table at the end says where the work stands.

The plan was audited against draft 9 of the specification, and revised on
2026-11-12 for draft 10, which moved the making of magic links to blue,
gave a name an account, and withdrew the protection profile for websites.
Phase A is almost untouched by that; phase B is not, and is set out again
in Part 3.

## Part 1. Points to settle first

### 1. What a portal is granted, and how it gets certificates

**Decided: a blue portal may be granted a list of static names, one
wildcard, or both.** An earlier recommendation here, a wildcard
certificate for every portal, was withdrawn: a portal that serves one name
needs nothing wildcard. The specification (§5) has the result.

| Granted | DNS records, once | Certificate |
|---|---|---|
| Static name, `<name>.<zone>` | Two: address and CAA | Its own, through the tunnel |
| Wildcard, `*.<label>.<zone>` | Three: address, CAA and the challenge delegation | One wildcard certificate, through red's DNS responder |

- Pairing a portal needs no DNS record, and there is no label per portal.
- Under a wildcard, fixed names and random names need no DNS and no
  certificate of their own. A name that has not been provisioned is
  refused.
- Blue keeps two ways of obtaining a certificate. Both ran together on the
  real domain in the spike.
- Deliverable 2 uses a static name only, so it needs neither port 53 nor
  red's DNS responder. Those arrive with wildcards in deliverable 4.

### 2. The multiplexer

**Decided: by a bake-off before any tunnel code is written.** Blue's side
of the multiplexer parses bytes sent by red, which is untrusted, so this
library is part of the attack surface.

| Candidate | Latest release | For | Against |
|---|---|---|---|
| `golang.org/x/net/http2`, with red as client and blue as server | 2026-10 | Maintained by the Go team; the most hardened of the four against hostile peers | Not made for this; needs an adapter for deadlines, which is where the WebSocket fault was |
| `github.com/libp2p/go-yamux/v5` | 2025-07 | Maintained fork of the library the spikes used; small change from the spike | No release since July 2025 |
| `github.com/xtaci/smux` | 2026-11 | Very active | One maintainer |
| `github.com/hashicorp/yamux` | 2024-09 | Proven in the spikes | No release in two years; needed an adapter |

**Result: libp2p/go-yamux is chosen** (specification §15; the results are
in §4), with Go's HTTP/2 library as the fallback. The spikes' library
failed under a keep-alive flood, declared a busy tunnel dead, and hung
four times under fuzzing.

The bake-off ran each candidate through the same harness and answered, for
each: do the specification's four requirements hold (§10); does a
WebSocket pass in a real browser; and do ten minutes of fuzzing its frame
parser in each role, with hostile input, cause a panic, a hang or
unbounded memory.

### 3. Building, installing and updating

**Decided:**

- One static binary per role, built without cgo, from a tagged commit, with
  pinned and checksummed dependencies.
- The binaries are built on the admin host. `portalgun red init` (and
  later `red upgrade`) copies `portal-red` over the operator's own login.
  The operator carries `portal-blue` to a private machine together with
  the invite. `portalgun` prints each binary's hash and each program prints
  its own, so they can be compared.
- No program updates itself, and nothing is ever downloaded from red.
- On each machine the binary belongs to root and the service account
  cannot write it.
- Upgrades go one program at a time, which the format rule of §10 allows.
- `portal-blue` is for Linux. From phase B it asks the kernel which
  account is calling its control socket and which account holds a
  listening port, and both are read in Linux's own way. Accounts are the
  machine's local ones, which a binary built without cgo can look up.

### 4. Accounts and confinement

**Decided**, with the owner's simplification: a machine runs exactly one
blue portal, always under an account of its own.

- `portal-red` runs as an account of its own, never root. The service
  manager gives it only the right to bind ports 53, 80 and 443, a private
  state directory and a read-only system.
- The locked SSH account that receives pushes is a different account. It
  hands the pushed file to `portal-red` through a spool directory and
  cannot read red's tunnel key.
- `portal-blue` runs as an account of its own, with the same confinement.
  Creating that account on the first consumer's machine is the owner's to
  do, because that machine is not mine to change.
- `portalgun` runs as root through `sudo`, as the spec says. It needs root
  for its directory and for the TPM.
- From phase B, a service that makes its own links runs under an account
  of its own too, and that account must be allowed to open blue's control
  socket. Which accounts may open it is set by the socket's group.

### 5. A signed zone is required

**Decided: `red init` refuses a zone that is not DNSSEC-signed,
unless told to proceed knowingly, and `check` fails if the signing later
disappears.** The CAA records are the prevention in §8. They only bind if
the certificate authority sees the true answers, and without signing a
network attacker between the authority and the DNS host can hide them. The
real zone is signed.

### 6. Finding code-level faults

**Decided:**

- A fuzz test for everything that parses bytes from another machine: names;
  signed envelopes; grants, statements and reports; the messages of blue's
  control socket; a link's token as it arrives in an address; the
  tunnel's control messages; the pushed file; the DNS responder; the event
  log.
- `make check` runs the formatter check, `go vet`, `staticcheck`, the unit
  tests with the race detector, which replay every saved fuzz input, and
  the end-to-end test. The longer fuzz runs and `govulncheck`, which
  needs the network, are in the slow gate (Part 4).
- Each deliverable ends with an independent code review and a security
  review before it is called done.

### Libraries

| Use | Choice | Latest release |
|---|---|---|
| TLS, HTTP, reverse proxy, signatures | Go standard library, at the exact version in `go.mod` (1.26.11: the vulnerability check refused 1.26.8) | |
| Certificates | `github.com/caddyserver/certmagic` | 2026-09 |
| DNS responder | `github.com/miekg/dns` (v1) | 2026-08 |
| TPM | `github.com/google/go-tpm` | 2025-12 |
| Registry | `modernc.org/sqlite`, which needs no cgo | 2026-11 |
| SSH to red | the system's `ssh` program | |
| Multiplexer | `github.com/libp2p/go-yamux/v5`. The tunnel writes its own keep-alive between the library's frames, so an upgrade must re-check that the library writes each frame in one write | 2025-07 |
| The caller's account on blue's control socket | `golang.org/x/sys/unix`, from the Go team | |
| Links, tokens, sessions | Go standard library: no new dependency | |
| Asking the kernel whose a connection is | `github.com/mdlayher/netlink`, chosen by the owner on 2026-11-14 over writing the socket handling ourselves | v1.11.2 |

The DNS library's author is moving development to a second version hosted
elsewhere; the first version still gets releases. Worth a look again at
phase C, which is where the DNS responder is built.

### Publishing

**Decided: the project will be published on GitHub**, so it is built as a
public repository from the first commit of code.

- The module path is `github.com/cmdruid/portalgun`, the account that
  holds the licence's copyright and the first consumer's repository.
- The licence is MIT and is already in the repository. The chosen
  libraries are under Apache 2.0, BSD, MIT and MPL 2.0 terms, all of which
  an MIT project may depend on.
- Nothing private is committed: no real host names, addresses, zones,
  account numbers or tokens. Tests and examples use reserved names such as
  `example.test`. The history so far was searched and holds none.
- `.gitignore` covers the spike directory and working notes, which stay
  out of the repository. Today only a local setting excludes them.
- Before the first push: the README says plainly that this is unfinished
  and not ready for use; a `SECURITY.md` says how to report a fault; and
  the whole history is searched once more for private details and secrets.
- The Go toolchain and the check tools are pinned to exact versions, and
  release builds strip local paths, so that a build can be repeated.
- No remote is added and nothing is pushed until the owner says so.

## Part 2. Phase A: one static name, end to end

Phase A is deliverable 2 of the specification (§15).

### The check that proves it

On one machine, with a local test certificate authority:

```
make check
```

passes, and its end-to-end test shows a request to a granted name arriving
at a test service through `portal-red` and `portal-blue`, with the name's
certificate obtained by blue, after `portalgun` commands alone set it up.

On the real machines, a smoke script shows the same from the confined
machine through the public host, in real browsers, on the certificate
authority's staging service. Nothing is published on a production
certificate until the review of the whole system at the end of phase E.

### Layout

```
AGENTS.md           how to work in this repository: gates, layout, rules for agents
cmd/portalgun  cmd/portal-red  cmd/portal-blue
internal/names      what counts as a name; matching
internal/signed     envelopes, prefixes, verification; signers (file, TPM)
internal/grant      grants, statements, reports, the pushed file; acceptance rules; the time floor
internal/state      files replaced by write-and-rename
internal/tunnel     handshake, multiplexer session, control stream
internal/pairing    the invite and the pairing string
internal/registry   the admin's SQLite file
internal/admin      commands, push, check, DNS lookups over HTTPS
internal/push       red's answer to a push, the locked account's command, the spool
internal/red        routing, limits, the service that takes pushed files, status
internal/notify     running the operator's notify or alarm program
internal/redcmd     portal-red's commands
internal/blue       certificates, proxy, state, reports, alarm
internal/bluecmd    portal-blue's commands
internal/link       phase B: links, sessions, the headers blue sets and the rule on other pages' requests, as rules with no network
internal/control    blue's control socket and its messages (one request, `names`, from step 5); phase B: the other requests and a port's owner from the kernel
internal/testutil   the test clock, the Pebble launcher, key fixtures, waiting helpers
test/e2e            the three programs on loopback against Pebble
test/smoke          the script for the real machines; also runs against loopback
test/browsers       the browser gate: headless Chromium and Firefox through the portals on loopback
deploy/             units and installers for the private machine and the admin host; a unit for the test service
man/                a manual page for each program (from phase B)
```

### Steps

Each step ends with its own check passing. The system runs end to end from
step 3, and is widened after that. A step that fails twice, or runs well
past its expected size, stops and is re-planned with the owner.

| # | Step | Its check |
|---|---|---|
| 0 | Multiplexer bake-off. **Done** | A written result and a choice |
| 1 | **Scaffold.** `go.mod` with every dependency and the Go toolchain pinned; `.gitignore`; `AGENTS.md`; `Makefile`; `internal/testutil` and the `test/e2e` skeleton, with Pebble pinned and started the way the spikes found reliable; `internal/names`; `internal/state`. **Done** | `make check` runs and passes; unit and fuzz tests for the name rules of §5, with the reviews' hostile names |
| 2 | **Formats.** `internal/signed`: envelopes, prefixes, the file signer, strict verification. `internal/grant`: every structure of §10 in full, the format-version rule and the pushed file. The entry kinds of later phases are parsed, and refused as unsupported until their phase. An entry's account and link generation number, and the pending requests and link counts in a report, are carried from the start and unused until phase B. **Done** | Unit and fuzz tests: wrong prefix, altered payload, non-canonical signature or encoding, wrong algorithm for the kind, oversize grant, unknown format |
| 3 | **Walking skeleton**, which is also the spike for signed grants and the tunnel in real code. A test helper signs one grant and statement and makes red's tunnel key; `portal-red` loads the file and routes by name; the tunnel handshake and one control stream; `portal-blue` verifies the signature, obtains its certificate (short-lived profile, authority address from configuration) and proxies an `open` name. Its contract fixes the tunnel's protocol name, the line that starts each stream, the control stream's framing and the pushed file's layout | The end-to-end test: one request through, against Pebble. If go-yamux cannot be made to pass within the step, switch to the HTTP/2 fallback and say so. **Done**, on go-yamux |
| 4 | **Acceptance rules**, alongside step 5: everything blue checks on a grant and a statement (§4), serial numbers, the time floor, the admin's refusal to sign with a clock behind its record and the override | Unit tests by table, one row for each refusal in §4, with the test clock; end to end: a lower serial, a future date, a clock set back. **Done** |
| 5 | **Registry and commands.** `red show`; `blue add`, `rm`, `list`; `name add`, `verify`, `rm`, `list` for static names, with lookups through a resolver the test supplies; `push`, a change kept pending when red cannot be reached, one result for each red; `portal-blue init` (pairing string with formats), `run`, `names`; `portal-blue`'s main program sends the process's standard log, which the certificate library writes to, into blue's own log as one fixed line. The push receiver behind the locked account, reached in tests over a local pipe; the first smoke script, passing on loopback | End-to-end test driven only by commands. A pushed file red refuses leaves the old one in force; one bad grant is left out and reported. The locked account's command refuses everything but its one job |
| 6 | **Reports and checking.** Blue's signed report (§4) and its sending; red's status record; `status`; `check` with every condition of §9, including the comparison of published records and DNSSEC with the registry; the notify command; blue's alarm and its triggers; removal of control characters from anything shown | End-to-end cases: a withheld grant, an altered report, a replayed report, a stale portal, a grant the registry never issued, and a changed CAA record each make `check` fail |
| 7 | **The data path's rules.** The handshake's name decides and 421; only WebSocket upgrades; header handling, including the removal of request headers that claim to be blue's own, in both spellings (§6), which applies to `open` names too; dialling `127.0.0.1`; port 80 redirect; nothing private logged; uniform refusals; every limit of §11 by name | End-to-end cases from the spikes: headers, 300 kB POST, a slow response, streaming, WebSocket, refused upgrade, forged headers, hostile names in handshake and request, ungranted name, unknown key, each limit reached. Browser gate: WebSocket, connection reuse and 421 |
| 8 | **Life over time.** Weekly re-signing; grant expiry; renewal, retry and back-off; an expired certificate not served; reconnection, displacement, dead-tunnel clean-up; a removed name closed at red. First, a short spike: does the certificate library renew a week-long certificate at the time the authority's renewal information gives, or at half its life, with our settings? | End-to-end cases with shortened lifetimes: an expired grant stops service; a forced renewal replaces a certificate; a displaced portal keeps retrying and raises its alarm |
| 9 | **The real machines.** A minimal `red init`: the two accounts, the locked command, the service units with their confinement, the tunnel key, the recorded host key, the zone's records and the DNSSEC check; a firewall rule on the public host that limits how fast one address may open connections (SPEC §11, "A full house"). The TPM signer. The timers on the admin host. Pairing on the confined machine | The service units pass the service manager's own verification. The TPM signer's test passes, run as root. The smoke script passes on staging, in two browsers |
| 10 | **Reviews.** An independent code review, and three security reviews, one from each attacker's position: a hostile public host; web and local attackers; stolen keys and recovery. Fixes | Every finding verified, then closed or recorded; `make check` and `make check-slow` pass |
| 11 | **Acceptance.** A test service on the confined machine at a public name, on a staging certificate, meeting the `open` bar | The smoke script, with the owner watching |

### Where the specification's requirements land

A requirement of the specification that no step names is built in the step
that owns its package, and its test carries its section number (Part 4).

| Specification | Phase A step | Later phase |
|---|---|---|
| §4 signed grants, statements, blue's clock, reports | 2, 4, 6 | |
| §4 restore and `reconcile` | | D |
| §4 pairing | 5 | |
| §5 static names; what counts as a name; the handshake's name decides | 1, 5, 7 | |
| §5 wildcards and everything under them; red's DNS responder | formats only, in 2 | C |
| §5 certificates: profile, renewal, retry, expiry | 3, 8 | |
| §5 names held back; `name move` | | D |
| §6 magic links: the exchange, sessions, what a service receives | formats in 2; removal of forged headers in 7 | B |
| §6 a name's account; requests and their approval; text from blue made safe to show | | B |
| §7 state directories, files replaced whole | 1 | |
| §7 red's event log; `events` | written from 7 | D |
| §8 CAA and DNSSEC checks | 5, 6 | |
| §8 `certs` | | D |
| §8 text from red made safe to show; notify command | 6 | |
| §9 accounts, confinement, building and installing | 9 | `red upgrade` in D |
| §9 `portal-blue register` and `link`; `portalgun request`; the control socket | | B (`map` in C) |
| §9 `name set` | | D |
| §9 help text | with each command | manual pages from B |
| §10 formats, format versions, tunnel handshake, streams | 2, 3 | |
| §11 limits | 7 | DNS answer rate in C; load in E |
| §12 keys; the TPM | 2 (file), 9 (TPM) | none |
| §13 tests | each step | |

### Needed from the owner

1. Before step 9: the two DNS records for the first static name, which
   `name add` will print, and the zone's CAA record changed to one that
   forbids all issuance. The `tunnel` record already exists. The staging
   records now on the zone go then.
2. Before step 9: an account for `portal-blue` on the confined machine.
3. At step 9: running the TPM signer's test, which needs root.
4. In phase B: the first service that makes its own links is `sheepdogd`
   itself, under an account named `sheepdog` on the confined machine,
   allowed to open blue's control socket (the owner's decision of
   2026-11-12; it stays on a staging certificate until the review of
   phase E). That account does not exist there yet, and making it, and
   running the service under it, is the owner's to do or to ask for.
5. The confined machine is also the test jail for now (the owner's
   decision of 2026-11-12). The tests may make and remove accounts of
   their own there and install `portal-blue`. They do not touch the
   owner's services or directories on it.

## Part 3. Phases

A phase is one deliverable of the specification (§15). Each ends the same
way: `make check` and `make check-slow` pass; the browser gate passes; the
smoke script, extended for the phase, passes on the real machines; an
independent code review and security review are closed; the README, the
help text and, from phase B, the manual pages say what now works; the build is tagged and its hashes recorded; and this
plan's status table is brought up to date.

| Phase | Delivers | Depends on | Exit check, beyond the common one |
|---|---|---|---|
| A | Deliverable 2: one static name, end to end (Part 2) | spikes | A test service reachable at a public name, on a staging certificate |
| B | Magic links: a name's account, requests from the private machine and their approval; blue's control socket; links made by blue; the confirmation page, sessions, the exchange and what a service receives (§6), the rule on requests that other pages cause, a name's links ended by a change to its entry, revocation, `portal-blue link` and `portalgun link revoke --all`; help text and a manual page for each program, with the advice for sites of §5 and the contract of §6 in `portal-blue`'s | A | A link's whole life in the end-to-end test, with a request filed, approved and served; the review's browser attacks replayed and refused; in the test jail, under real accounts made for it, only a name's owner can make its links |
| C | Wildcards: red's DNS responder, the challenge relayed up the tunnel, the wildcard certificate; fixed names and random names; `map` over the control socket | B | A wildcard certificate from Pebble by DNS; on the real zone, from staging through the delegation |
| K | Keys and sockets, for the first consumer (SPEC §6, "Protected names, keys and sockets"): a name's ways in declared by the admin (`link`, `key`, or both); keys made, listed and revoked by a name's account, carried in the path, with a narrow route and a limit for each name; a Unix socket as a destination for every kind of name; a door name, a fixed name under a wildcard with a random label; help text and manual pages; its own code and security reviews | C | End to end and on the real machines: a program reaches a service on a socket through a door name with a key, and nothing else does; a key's whole life; a name with both ways in. Then the first consumer behind it, on the one production certificate the owner allowed ahead of phase E |
| D | Operations: full `red init` and `red upgrade` on a fresh host; `certs`; `events`; names held back; then `reconcile`, `name move` and `name set`; controls for rotating keys, the admin's signing key first (a new key, every portal marked for pairing again, the registry and its history kept) | A for the first four; B and C for the last three | A rebuild of the public host and a restore of the admin directory, both rehearsed on the real machines; the open spike on revocation answered |
| E | Hardening: a tunnel dropping during a request; many connections, and a few clients holding a name's connections; a red that sends very small frames to make blue hold memory, and whether to detect it or move to the fallback multiplexer; the written threat model; a security review of the whole | B, C, D | Reviewers' findings closed. Then, and only then, production certificates in general. One name has one earlier, by the owner's decision of 2026-11-13: the first consumer's, at the end of phase K |
| F | `login` mode | E | Later; not planned here |

- **The order from here (the owner's decision of 2026-11-13): C, then K, then the first consumer.** The first consumer is a service that programs call, so it goes behind a key, not a link, and behind a door name, which needs C's wildcards. Each of C and K is planned in steps of its own before it starts, as B was.
- **B and C run one after the other.** Both change blue's request path,
  name matching and the registry, so running them together would collide.
  What lets them be short is that phase A already defines every signed
  structure of §10: B and C add behaviour, and B the control socket's
  messages, but no change to a grant or a report.
- **Phase B is planned in steps of its own**, as phase A is in Part 2:
  "Phase B, step by step", below.
- **The first part of D runs alongside B and C**: `red init` and `red
  upgrade`, `certs`, `events` and the hold-back touch only the admin's
  commands and the public host's set-up. `reconcile`, `name move` and `name set` come last, because they must understand everything B and C
  add to a grant.
- **The format version stays at 1** until the first tagged release at the
  end of phase E. Before that nothing is deployed that must be upgraded in
  place, so the two-version rule of §10 has nothing to keep compatible.
- **Order of risk.** Phase A carries the riskiest unknowns still open
  (signed grants and the tunnel handshake in real code), so nothing else
  starts before its step 3 runs.
- **Publishing** can happen at the end of any phase from A on, with the
  README stating what works. Recommended: at the end of phase A, so that
  the history is public from the first working version.

### Phase B, step by step

Phase B is deliverable 3 of the specification (§15): magic links.

**The check that proves it.** On loopback, `make check` passes, and its
end-to-end test, driven by commands alone, shows a link's whole life: an
account asks for a name, the admin approves it, the account makes a link,
a visitor confirms it and reaches the service with blue's three headers,
and the link's end closes what the visitor had open. `make browsers`
shows the same exchange in headless Chromium and Firefox, pressing the
confirmation page's real button, and shows a hijacked sibling name's
attacks refused. In the test jail, under real accounts made for it, only
a name's owner can make its links.

**What phase A left narrow, and phase B widens.** `name add` takes
`--mode link`. Blue serves static `link` names; wildcards stay phase C.
The control socket admits more than blue's own account and carries the
`link` and `register` requests. Blue's report fills its counts of links
and its pending requests, which the formats of step 2 already carry: no
signed structure changes, and red changes only if a review finds a
reason.

**No new dependency**, in the programs or the tests. Tokens, hashes,
cookies and the socket use Go's standard library. The browser gate drives
each browser by the remote protocol the browser itself ships, from a
small client in `test/browsers` (step B1). A driver library was the other
candidate: the maintained one for Go covers Chromium only, and brings a
tree of modules for what is test code.

Each step ends with its own check passing, and what it had to settle is
written into the specification as **Proposed** and confirmed by the owner,
as in phase A. A step that fails twice, or runs well past its expected
size, stops and is re-planned with the owner.

| # | Step | Its check |
|---|---|---|
| B1 | **Spikes**, outside the tree. (a) Press the confirmation page's button from a Go test in both browsers, by real input, on a page with no script. (b) Under the confinement of blue's unit, in the test jail: read a socket caller's account number from the kernel, its name from the machine's account file, and a listening port's owner | A written result for each, and the driver chosen. **Done** 2026-11-12 (SPEC §6, "Before phase B is built"). (a) Both browsers pressed the button by real input and the test read the page and the cookie after, with no library and no driver program: Chromium by its DevTools protocol over a pipe, Firefox by Marionette, the protocol its own driver speaks; about 200 lines of test code each. (b) All three read correctly |
| B2 | **One link, end to end.** `name add --mode link` with an account. `internal/link`: a token, a link, a session, as rules with no network. The control socket admits its group and names the caller through one small function; `link new` with its defaults. Blue serves a static `link` name: the confirmation page, the confirmation, the cookie, the three headers to the service, the `401` in the service's place. State saved before the cookie is sent | End to end, by commands: a link made as the name's account, opened, confirmed, and used; no session, no service. Browser gate: the same in both browsers, pressing the button |
| B3 | **A link's life.** Every option of `link new` with its limit; `link list`, `link revoke`; signing out; expiry and idleness on the test clock; uses counted one confirmation at a time; activity saved each minute; a restart; a full disk; the limits on links and sessions; who may call, and an account whose number no longer belongs to its name; a session's end closing its WebSocket and its streamed answer; a session on another name, two cookies, a second `t`; the report's counts; `names` | A table with a row for each rule and refusal of "Making a link" and "The exchange"; fuzz tests for a token in an address and for the socket's messages; end-to-end cases for revocation with a WebSocket open, and for many confirmations of a one-use link at once, of which one wins |
| B4 | **Other pages, and what the service receives.** The rule on requests that other pages cause, as one pure function; blue's cookie removed before forwarding and refused from a service; `X-Portalgun-Answer` on the two answers, and removed from a service's; the framing header; the connection closed after an answer without a session | The rule's table, with `Origin: null` and an `Origin` carrying a port. Browser gate: a sibling name's `fetch`, POST, WebSocket, frame and form, and its own link confirmed in the visitor's browser, all refused; a link followed back works; a service worker that answers only GET changes nothing |
| B5 | **The admin ends links.** Blue ends a name's links and sessions when a grant arrives without the name, or with another mode, account or generation; `portalgun link revoke --all`; a generation never used twice for a name | First the failing test: a name removed and added again between two pushes. A table of entry changes at blue. End to end: `link revoke --all` and a push close an open WebSocket and spend every link, and a new link works |
| B6 | **Requests.** `portal-blue register` and `--cancel`; the port's owner read from the kernel through one small function; the limits and the seven-day lapse; the request in blue's report; `portalgun request list`, `approve`, `dismiss`; blue dropping a request once granted | End to end, by commands: a request filed, shown, approved, its records verified, the name served, a link made on it. Refused: a port the asker is not listening on, a fifth request, a name that exists, a request the newest report no longer holds; a request with escape codes is shown escaped and cannot be approved |
| B7 | **Help text and manual pages.** Each command's help read against what it now does; `man/` with a page for each program; in `portal-blue`'s, the advice for sites (SPEC §5) and what a service may rely on (SPEC §6); the installers put the pages in place | The pages pass the manual formatter's own check with no warning; a test fails if a command a program accepts is missing from its page |
| B8 | **The real machines.** The new build on the public host and in the test jail; the installer leaves the socket open to blue's group. The smoke script for real machines makes an owner and a bystander account in the jail, runs a test service under the owner, and removes all three after | On staging: the owner makes a link and the bystander cannot, nor revoke one; root can; the bystander cannot register the owner's port; an account deleted and its number given to another is refused. Headless Chromium and Firefox follow a link over the internet and press the button; a page on a sibling name tries a WebSocket, a GET and a frame, and is refused |
| B9 | **Reviews.** An independent code review, and three security reviews: from the web (a sibling page, a link's holder, a scanner that presses buttons); from the private machine (a bystander account, a name's own account, a service that misbehaves); from a hostile public host and a hostile portal whose text reaches the admin. Fixes, each from a failing test | Every finding verified, then closed or recorded; `make check`, `make check-slow`, `make smoke` and `make browsers` pass |
| B10 | **Acceptance**, and the first consumer. With the owner watching: the smoke script of B8 on the reviewed build, and a link opened in the owner's browser. Then `sheepdogd` behind a `link` name on staging, as the owner decides | The owner's browser reaches the test service by a link, and loses it when the link is revoked |

Order: B3 follows B2. B4 and B5 then run side by side, since one changes
blue's request path and the other the registry and what blue does with a
grant. B6 follows both. B7 can start once B6's commands are fixed.

Needed from the owner in phase B:

1. Before B2: a word on the points of SPEC §6, "Before phase B is built".
   The first two shape B2, and the owner decided them on 2026-11-12: the
   control socket admits blue's own group, and an account is always given
   with its number. The rest are confirmed as their steps end.
2. Before B8: the two DNS records for a `link` name on the real zone, as
   `name add` will print them, and the two for an `open` sibling name to
   play the attacker. The test name of phase A serves as the sibling if
   its records are still there.
3. At B10, for `sheepdogd`: an account `sheepdog` in the test jail, in the
   group `portal-blue`, with `sheepdogd` running under it and listening on
   `127.0.0.1`; and what in `sheepdog` asks for links and reads the three
   headers. That code is in the owner's repository, which this work does
   not edit. `sheepdogd` must not be run under an account the service
   manager makes for the moment: blue cannot name such an account.

### Phase C, step by step

Phase C is deliverable 4 of the specification (§15): wildcards. Drafted on
2026-11-13 and revised the same day after an independent review of the
draft, which found its spikes asking questions already answered, its
riskiest unknowns left for later steps, and several checks that a broken
feature could pass.

**The check that proves it.** On loopback, `make check` passes, and its
end-to-end test, driven by commands alone, shows a portal granted
`*.<label>.<zone>` obtaining the wildcard certificate from the test
authority by a DNS challenge that red answers, then serving a fixed name
and a mapped random name under it, while a name never provisioned, a
deeper name and an unmapped random name are closed. `make browsers` shows
two names under one wildcard certificate in both browsers, with a request
for one on the other's connection answered 421 and retried, and a random
name's page unable to use a fixed `link` name's session. On the real
machines, the same from the staging authority through the zone's
delegation, and a second certificate account refused the wildcard.

**What changes, and what does not.** Red gains a DNS responder and one
tunnel message; blue gains the DNS challenge and serving under a
wildcard; the admin gains the wildcard forms of `name add` and `name
verify`. The grant already carries wildcards, fixed names and random
names, and `grant.Lookup` already matches them. The report gains what
the admin must see: destinations and mappings (SPEC §8, "Standing
rules"). Red's code changes, so the public host is redeployed. Every
step follows what the audit of the unbuilt parts wrote into SPEC §8.

**Dependencies.** None new: the DNS library is decided and pinned
(miekg/dns, SPEC §15), and the certificate library already obtained a
wildcard by a DNS challenge beside static names in the spikes.

| # | Step | Its check |
|---|---|---|
| C0 | **Before anything is built.** The owner decides who may `map` a name to a port, and which label of a door name is random (SPEC gaps below). A small agent writes one numbered digest of every wildcard rule in the specification, with line numbers, which every later brief is given in place of the sections. A minimal `red upgrade` (from phase D: a new binary on a prepared host, keys kept) and the public host brought to the current build with it, with UDP and TCP 53 shown reachable on its public address | The digest; the public host on the current build with its keys unchanged and the tunnel up; a question to its port 53 answered or refused, not lost |
| C1 | **One spike, on what is not yet known.** (a) The test authority takes one DNS server for the whole run: a stub in `internal/testutil` that delegates each test's challenge name to that test's red. (b) Blue's certificate code has one configuration; a wildcard needs a second, and renewals from the shared cache must go to the right one with the counting of attempts and the held port intact. (c) What the staging authority does after several failed validations for one name | Against the test authority through a delegating stub that itself holds no TXT record: a wildcard issued by DNS while a static name is issued by its own challenge, in one portal, and a forced renewal of each going the right way. A written answer for (c) |
| C2 | **One wildcard, end to end.** The tunnel's challenge message (blue offers a value, red confirms it is served, blue withdraws it); red's responder answering exactly that value for exactly the holder's challenge name; blue obtaining the wildcard certificate; one fixed name served. A test helper signs the grant | End to end: the certificate obtained; red's count of answers above zero; the stub holding no TXT record; a value offered by a portal without the wildcard refused; no validation asked before red confirmed; no certificate with the responder stopped; a forced renewal succeeding; one request through a fixed name |
| C3 | **Names under a wildcard, on blue.** Fixed names with their mode (open, or link with phase B's rules unchanged); random names, the port block, `map` and `unmap` over the control socket and as commands, with the local-trust warning and the owner's rule for who may; mappings kept in blue's state; no new certificate order for a new name; what is closed at the handshake, by blue as by red; `unmap` and a grant that drops a name closing their connections; a deeper name; one name's request on another's connection | A table with a row for each rule of §5; the end-to-end cases of §13 for wildcards; a name never provisioned refused at red without reaching blue; in the browser gate, "connection reuse and 421", and phase B's sibling attacks from a random name under the same certificate as a fixed `link` name |
| C4 | **The admin's side**, beside C3. Registry kinds for a wildcard, fixed names and random names, with a name's destination stored as a kind so that a later socket needs no new format; one generator of random labels, strong enough for a door name; `name add '*.<label>'` with its three records, `--random` and `--ports`; `name add <name>.<label>`; `name verify` for a wildcard (address, a delegation that really is one, CAA exactly as expected); `name rm`; the wildcard's label held back as names are; the delegation's name servers in `check` | By commands, with the test resolver: each form accepted and each refusal; a wildcard pending until its three records verify, and not verified by a wildcard address record standing in for the delegation; the pushed grant as §10 gives it |
| C5 | **The responder against the internet**, beside C3 and C4. It runs only while some portal holds a wildcard. UDP and TCP; only the public address; twenty answers a second for each source, in a table of bounded size, answering over the limit in the way that makes a resolver come back by TCP; limits on TCP connections and on questions for each; recursion off; nothing for ANY or zone transfers; no answer much larger than its question; the question's letter case returned; refused questions counted, not logged one by one; a value never served for another portal, after withdrawal, after its tunnel closed, or after ten minutes; values in memory only; several values for one label at once; the firewall and the unit on the public host | A table of questions and answers; a fuzz test of questions; the ten minutes on the test clock; spoofed sources neither growing the table past its bound nor using up a validator's share; the unit and firewall in the host-preparation tests |
| C6 | **Life over time.** Back-off; a reconnection between the value's handing over and the validation, with the value sent again and the order succeeding; the alarm and `check` when a wildcard's certificate fails or nears its end | End-to-end cases with shortened lifetimes, as phase A's step 8 |
| C7 | Help text and manual pages for what C added | The pages' tests |
| C8 | **The real machines.** A wildcard on the real zone from the staging authority through the delegation; the smoke script extended | The script passes: a fixed name and a mapped random name served, a name never provisioned refused; a second certificate account refused the wildcard under the CAA record, which no loopback test can show; the responder refusing other names from outside |
| C9 | **Reviews.** An independent code review, and three security reviews: from the internet at red's port 53; from a hostile public host; from the private machine. A small agent lists rules without tests. Fixes, each from a failing test | Every finding verified, then closed or recorded; every gate passes; the real responder tried again with what the reviews found |
| C10 | **Acceptance** with the owner | In the owner's browser: a fixed name and a mapped random name under the wildcard served, a name never provisioned refused |

Order: C0, C1, C2. Then C3, C4 and C5 side by side: they touch blue, the
admin and red. C6 follows C3 and C5. C7 starts once C4's commands are
fixed. The review from the private machine is briefed at the end of C3,
on `map` and the port block, not left to C9: phase B's costliest late
findings came from that position.

What the specification left open for the owner was decided on
2026-11-13 and is in SPEC §8, "Standing rules": a wildcard has one
account, which alone maps its random names and asks for names under it;
the admin sees mappings; a door name's first label is the random one.

To be written as **Proposed** before the step that needs each: the
challenge message's form; when a fixed name becomes active; the form of a
random name, how many, the size and range of a port block; `name rm` for
a random name; the responder's own records and their lifetimes; its
limits beyond twenty answers a second; what counts as a working
delegation.

Needed from the owner: the decisions above before C3; at C4, once `name
add` prints them, three records for a wildcard label on the real zone,
one of them a delegation, early enough for a resolver's memory of their
absence to clear before C8.

**Who does the work, and how inference is spent.** The main session
writes each contract and reads every file where a mistake is a security
fault. Everything else goes to the cheapest model that does it reliably,
three or four agents at a time, each with one package and one gate.

| Step | Main session | Sub-agents (model) |
|---|---|---|
| C0 | The owner's questions; the public host | The digest of wildcard rules, and a summary of the real-domain spike's code (Haiku); `red upgrade` (Sonnet) |
| C1 | The spike's question; the stub in `internal/testutil` | The spike (Sonnet) |
| C2 | The message's contract; integration | The tunnel message, after the existing ones (Sonnet); the responder's rule from question to answer, pure and by table (Sonnet); blue's second certificate configuration (Opus) |
| C3 | The table of §5's rules | Blue's serving under a wildcard, mapping state and closing connections (Opus); `map` over the socket and as a command, after phase B's pattern, with end-to-end and browser cases (Sonnet); then the private-machine review of it (Opus) |
| C4 | Command design; the registry's change | One agent for the registry and the commands, since they share a package (Sonnet) |
| C5 | Reads the responder | Its limits, table and lifetimes (Opus); the fuzz test and the table of questions (Sonnet); unit and firewall folded into that brief |
| C6 | Which lifetimes to shorten | The cases (Sonnet) |
| C7 | Reads the pages | Pages and tests (Sonnet) |
| C8 | Everything on the real machines | The script's new cases (Sonnet); triage of logs (Haiku) |
| C9 | Verifies each finding | Three reviews and the code review (Opus); rules without tests (Haiku); fixes grouped by package, one agent each (Opus for red and blue, Sonnet for the admin) |

Changed by the owner on 2026-11-14, for pace: an agent runs only the tests of the packages it changed, the main session runs the full gates once for each batch of changes it integrates, and what acceptance does not need waits until after it (listed under "Deferred until after C10" below).

Rules that held cost down in phase B and are kept: a pure rule is written
once by a mid model against a table; a reviewer's proof becomes the
failing test of its fix; an agent runs its own narrow gate and the main
session runs the full one once for each integration; the slow gate runs on
a copy of the tree while work goes on; every agent is given the digest,
never the whole specification.

### Deferred until after C10

Recorded on 2026-11-14 so that phase C can be accepted first.

- Tests for the wildcard rules that have none and are phase C's own:
  nothing is looked up until `name verify` is run; a failed verify says
  how long the wait may be and can be run again; challenge values are
  held in memory only; commands that change the registry sign and push
  before they return; when a removed wildcard's label is released. And a
  look at the ten rules whose tests may prove less than the rule says.
- From the review as a hostile public host: red can show the admin a
  stale report for up to a day (the specification's sentence that red
  gains nothing by dropping reports is no longer true, since reports
  carry mappings); red can make blue fail about twenty validations an
  hour while no certificate is in hand, more than "a few an hour".
- From the review on the private machine: a full disk can leave an
  `unmap` unsaved; the label `probe` can be asked for under a wildcard.
- From the code review: the nits; the account file that cannot be read.
- A warning in `request list` when a request's port is one another name
  leads to.
- Tests that failed now and then and were not explained:
  `TestSlowServiceFastClient`, `TestRequestAfterNameRemoved`, and first
  issuance timing out when a dozen worlds run at once.
- Questions to red's port 53 from a machine that may send DNS out.
- Firefox's retry after 421, which it has never been seen to need.

### Phase K, step by step

Phase K builds SPEC §6, "Protected names, keys and sockets", for the first
consumer: a service that programs call at one path. Drafted on 2026-11-14
and revised the same day after an independent review of the draft. The
review found that the draft's rule for who may open a socket refused the
set-up the draft itself expected; that the owner of a Unix socket can be
judged on the accepting side, as a port's is, where the draft had settled
for who called `listen`; that the one production certificate could not be
had as planned, since a portal has one authority; that cutting an
over-long body in mid-stream still hands the service a whole first piece;
and that a name with both ways in would have passed blue's cookie to the
service on a key's request. It ran the draft's spikes on the request
path and the body itself, so those are answered and not steps.

**The check that proves it.** On loopback, `make check` passes, and its
end-to-end test, driven by commands alone, shows:

- the admin adding a door name (a fixed name under the wildcard, its label
  26 random characters) with `--mode key`, a socket and a route, and the
  name's account making a key with `portal-blue key new`;
- a client calling `https://<door>/<key>/<route>` reaching the test
  service on a Unix socket, which sees the route's path without the key,
  `X-Portalgun-Key` and `X-Portalgun-Payload`, and nothing of blue's
  cookie;
- each of these refused by blue with the service's count of requests
  still 0: no key; a revoked key; an expired key; another name's key; the
  key on another path, with another method, with a body over the largest
  or of unknown length; a path not in plainest form (`/K%2Fx`, `/K/%78`,
  the absolute form, an empty segment); an upgrade;
- a name with both ways in serving a browser by link and a program by
  key, the service never sent both sets of headers, blue's cookie never
  passed on a key's request, and a `Set-Cookie` of blue's cookie from the
  service removed;
- a key refused at the edge, not only gone from `key list`, after: a
  change of the name's ways in, a change of its destination's kind,
  `portalgun key revoke --all`, and each of those across a restart of
  blue;
- with the name's account set to a number that is not the service's, the
  same socket refused; with it set right, served.

In the test jail, with real accounts: a socket that a third account can
open is refused, and so is one whose connections another account accepts.
On the real machines the same holds through red, and port 80 refuses the
door name.

**What the review settled, with what it ran** (kernel 7.2, Go 1.26; the
private machine's 6.1 is step K1's).

- *The request path.* `r.RequestURI` is the request-target as sent, over
  HTTP/1 and HTTP/2: fifteen targets reached the handler unchanged. The
  rule is a pure function over it: `/`, 43 characters of the base64url
  alphabet, then the route's path byte for byte, then an optional query
  that blue does not read. Absolute form, `*`, `#`, a backslash, a `%` in
  the first segment are not a key. Lookup is by the SHA-256 of the 43
  characters, within the name asked for.
- *The body.* A reader that fails at the limit does not keep the service
  from a complete first piece of a chunked body. So a key's request must
  declare its body's length: over the largest is refused (413) and an
  unknown length is refused (411), both before a byte is read.
- *A socket's owner.* The kernel's socket table, asked through the same
  netlink family blue already uses, shows for blue's own connection no
  peer before the service accepts and, after, the accepting socket with
  its owner's number. So the rule of a port stands for a socket: the
  owner is the account whose process accepted (SPEC §8), and a service
  started by systemd's socket activation is not refused for it.
  `SO_PEERCRED` shows who called `listen`, before and after, and is not
  the rule.
- *Mounts.* A socket in a read-only mount can be connected to.

**Signed structures and state that change.**

| Where | Change | Limit | Fuzz |
|---|---|---|---|
| Grant entry (static, fixed) | `mode` is one of `open`, `link`, `key`, `link,key`; a `port` or a `socket` path, never both; `key_generation` when the mode holds `key`; `route` (one exact path, a sorted set of methods, the largest body) when it holds `key`; `key_max_ttl`; `door` (fixed names only); an account required unless `open` | the grant's; path 107 bytes, route path 256 | the grant's, extended |
| Report | a destination of kind `socket` with its path; for each key name, its count of live keys | the report's; the most names a portal holds measured again | the report's, extended |
| Control socket | `key new`, `key list`, `key revoke`, `key revoke --all` | 4096 bytes | the request's and the answer's, extended |
| Registry, schema 7 | the new modes; destination kind `socket`; the route, `key_max_ttl`, `door`; a key generation remembered beside the link generation | none | migration test from 6, with a `link` name that has no account |
| Blue's state, file `access-keys` | each key: hash, identifier, made, expires, payload, the entry it was made under | as `links` | its decoding |
| Request-target of a key | the rule above | the header limit | `FuzzKeyTarget` |
| Socket path and its files | the rule of K3d | 107 bytes; account files as now | its parsers |

No new library: `golang.org/x/sys/unix` and `github.com/mdlayher/netlink`
are already chosen.

| # | Step | Its check |
|---|---|---|
| K0 | **The owner's decisions** (below); a numbered digest of every rule of phase K from SPEC §6 and §8, for briefs; the details written into the specification as Proposed, §5's "not in the first version" brought into line | The digest; the decisions recorded |
| K1 | **Two spikes on the private machine's kernel**, not committed. S1: the socket table's answer for blue's own Unix connection before and after accept, with the listener made by one account and accepted by another, and under socket activation, asked without privileges for another account's socket. S2: under blue's unit as deployed, connect to a socket reached by the chosen means of access; `lstat` on each part of its path | One yes or no for each; a "no" changes the rule or the unit before K3 |
| K2 | **Contracts**, by the main session: `Mode.HasLink` and `Mode.HasKey` and every place that compares a mode listed for its package (an inventory); the exported types of the grant, the report and the control messages; package `internal/key` and `internal/sockpath` as signatures; blue's key methods as an interface; `portal-hello --socket`, echoing the path and headers it got; a socket world in `test/e2e` | It builds; a table of cases for each pure rule, one row for each refusal |
| K3a | `internal/grant`, `internal/request`: the modes, the entry's new fields, the report's | Table rows; one spelling only; fuzz |
| K3b | `internal/key`: the key, its store (made, checked within a name, revoked, all revoked, ended by a changed entry, lapsed), the file's encoding, the request-target rule | Table rows; a key of one name refused at another; both fuzz tests |
| K3c | `internal/control`: the key messages. `cmd/portal-hello`: `--socket` | Fuzz; the service answers on a socket |
| K3d | `internal/sockpath`: the pure rule over what `lstat` and the account files say about a path: absolute, plain, no link on the way, each directory root's or the owner's and closed to others, the file a socket of the owner's with nothing for others, and its group's members no more than the owner and blue | Table rows, one for each refusal |
| K4 | **The thin slice** in blue, one agent: a socket as a destination (the path rule at every connection, the dial, the owner asked of the kernel before a byte is sent); the `key` way (lookup, removal, route, method, declared length, headers); a key made over the control socket | End to end: a key reaches the service on a socket; the service's count stays 0 for each refusal; the wrong account's number refused; the service's echo shows no key in what it got; no key in blue's log |
| K5 | **The rest of blue**, the same agent after K4: both ways in on one name (blue's cookie removed from a key's request, blue's headers on its own answers, the service's answers cleaned); `Referer` removed and `Referrer-Policy` set; the limit for each name, with every way out giving its place back; `access-keys` kept across a restart; keys ended by a changed entry and by the generation; the report's new fields; door names hidden in `portal-blue names` from other accounts | A row for each in the check above; 300 failed requests, then the limit's full number still admitted |
| K6 | **The admin**, beside K5: schema 7; `name add --mode key --socket --route --door --key-max-ttl`; an `open` name refused on a protected name's socket; `key revoke --all`; `status` showing sockets and key counts; the authority for the consumer's certificate, as decided | By commands: each flag, each refusal, the grant pushed; the migration |
| K7 | `internal/bluecmd`, beside K5: `key new`, `list`, `revoke`, `revoke --all` | The commands' tests against the interface |
| K8 | `internal/red`, beside K5: port 80 refuses a name whose ways in hold `key` | The table, with a row for `key` and one for `link,key` |
| K9 | **Integration**: the whole check by commands; the smoke script; the browser gate on a name with both ways in. Help text and manual pages beside it | The loopback half of the check; all gates once |
| K10 | **An early reading from the private machine** of the socket rules and the key file, then the test jail with real accounts | Each finding a test that fails first |
| K11 | **Real machines**: `real-keys.sh`; red upgraded; a stand-in service on a socket; a staging certificate | The script passes: a door name served by key; each refusal; port 80; another account's socket refused |
| K12 | **Reviews**: the code; a client on the internet; an account on the private machine; a hostile public host; the rules without tests | Findings verified, then closed or recorded |
| K13 | **Acceptance** with the owner, then the consumer's own set-up and its production certificate | The owner's program reaches the stand-in, then the consumer |

**Order.** K0, K1, K2. Then K3a to K3d at once: four packages, none
shared. K4 and K5 are one agent in `internal/blue`, one after the other:
blue's request path is never divided. K6, K7 and K8 run beside K5. K10
starts when K5's socket rules are in, not at K12.

| Step | Main session | Sub-agents (model) |
|---|---|---|
| K0 | The decisions; the Proposed text | The digest (Haiku) |
| K1 | Runs both on the private machine | The two programs (Opus, one agent) |
| K2 | Every contract; `test/e2e` | The inventory of mode comparisons; the tables of cases from the digest (Haiku) |
| K3 | Reads K3b and K3d | grant and request, key, control and hello, sockpath (Sonnet, four at once) |
| K4 | Reads every line of the dial and the removal | blue (Opus) |
| K5 to K8 | Integrates; reads K5 whole; the gates once | blue (Opus); admin and registry, bluecmd, red (Sonnet) |
| K9 | The gates | The end-to-end and smoke cases, the pages (Sonnet, two) |
| K10 | Runs the jail | The reading (Opus) |
| K11 | Everything on the real machines | The script (Sonnet) |
| K12 | Verifies each finding | Four readings (Opus); the rules without tests (Haiku); fixes by package (Opus for blue and red, Sonnet elsewhere) |

An agent runs only the tests of the packages it changed. The main session
runs `make check` once for each batch it integrates (after K3, after K5
to K8, after K12) and `make check-slow` at the end of K5 and of K12.

**The owner's decisions, before K1.**

1. *Where the consumer's door stands.* A fixed name takes its wildcard's
   account, a portal holds one wildcard, and a machine runs one portal
   (all Decided). The one wildcard on the private machine is the test
   account's. So either the test wildcard is removed and a new label is
   added whose account is the consumer's, or the consumer runs as the
   test account.
2. *Which certificates become production ones.* A portal has one
   authority, and a door name is covered by its wildcard's certificate.
   "Its name, and no other" (Decided) then needs either an authority set
   for the wildcard apart from the portal's other names, which is new
   code in K6, or a portal that holds nothing else when it turns to
   production.
3. *How blue's account may open the socket.* Every account that uses the
   control socket is in blue's group (Decided), so that group cannot be
   the one that opens a service's socket. Proposed: the socket's group
   may be any group whose members are no more than the name's account and
   blue's; a path with an access list is refused.
4. *The most names a portal holds* (found at the end of phase C): 40 with
   the report's limit as it is, about 200 at 512 kB, about 600 at 1 MB.

Answered on 2026-11-14: (1) a new wildcard label whose account is the
consumer's, holding only the door, added at the end of phase K when the
test wildcard is removed; phase K itself is built and tested on the test
wildcard. (2) An authority for the wildcard's certificate apart from the
portal's other names, built in K6 and reviewed in K12. (4) Forty, built
and in the specification (§8, "The most names a portal holds"). (3) The
owner asked for something better than a group for each account: one
directory of sockets, set up once with blue, in which a socket takes a
group that only blue is in (SPEC §6, Proposed; the owner said to
proceed). Step K3d's rule shrinks to the file itself.

Proposed without asking, for the owner to confirm with the rest: a key
generation apart from the link generation; the limit for each name
applies to a key's requests, 250 at once, counted after the key is
checked; a key's request declares its body's length; `key new` without
`--ttl` takes the entry's longest life if there is one.

**Deferred until after K13,** found by phase K's reviews or its building
and not needed for acceptance:

- A link does not record its name's mode, so a change between `link` and
  `link,key` alone would not end links; nothing makes that change in
  place before `name set` (phase D).
- A request already being answered when its key ends runs to its end;
  links close their connections. Proposed: keys as links.
- A key generation is a time, so the public host sees when keys were
  revoked; a counter would show only that they were.
- `status` shows key counts from a report that may describe an older
  grant, with only the portal's own line saying so.
- The refusal "not accepted by the name's account" is logged once for
  each request; the newer refusals are limited to one line a second.
- The admin's `name list` puts its note on a missing account in the
  account's column; `modeNote` keeps a branch nothing reaches.
- The smoke script has no key name (its world has no account); the
  browser gate has no case for a name with both ways in.
- An inode number of the kernel's that wraps (hours of work for an
  account) can cost a connection its answer, never pass one.
- On a name with both ways in, a request with a session whose path begins
  with a key outside its route is forwarded with the key in its path, so
  the service sees a key there, as it already did an ended one.
- Of phase K's 88 rules, 67 have a test that proves them and 12 are
  statements with nothing to test. Weakly tested: an account cannot
  change a name's mode; blue refusing an open random name on a protected
  destination; a key name's answer to the link pages' paths; the
  directory as the installer makes it (shown on the real machines only);
  a service started by socket activation; a socket in the abstract
  namespace; red dropping a name two levels under a wildcard; `register`
  and `map` for a name not granted. Untested because not built: the
  wildcard's own authority.
- `real-wild.sh` and `real-links.sh` still quote what they send to the
  private machine in the older way that `real-keys.sh` no longer uses.
- The alarms `kernel slow` and `sockets strays` are in the code and the
  manual; §9 of the specification lists neither yet.

**Not in phase K.** A route that is a prefix, several routes, an upgrade
on a key; `register` for a key name or a socket (the admin adds the
consumer's name); a socket for a random name; a limit for each name set
by the admin; a limit on wrong keys (256 bits need none); the consumer's
binding of its own token to a key, which is the consumer's to build;
`name set`. What phase C deferred stays deferred.

### Progress and decisions

- **Status** is a table at the end of this plan, one row for each step,
  updated when a step's check passes and committed with it. A new session
  starts by reading it and `AGENTS.md`.
- **Decisions** live in the specification. If building shows the
  specification to be wrong or silent, work on that point stops; the
  problem is written down with what was found; the owner decides; and the
  specification is changed first, with its draft number raised. No agent
  edits text marked **Decided** on its own.

### Phase L, step by step

Phase L makes the commands easier to use. It builds
`docs/proposals/cli.md`, which the owner approved on 2026-11-15 after an
independent review: the words (gateway, machine, portal, unlisted, access,
ask, issuer account), parts A, B and C, and the programs' names left as
they are. Decided with it: old command words are removed, not kept as
aliases.

The check that proves part A: every flow in the proposal's "before and
after" that part A covers runs as written against the built programs
(`make smoke`), the end-to-end tests pass using only the new commands, and
no old command word is accepted by any program.

| Step | What | Who | Check |
|---|---|---|---|
| L0 | The exact surface as numbered rules (a digest for the agents), reviewed independently before any code | main session; Opus reads | findings answered |
| L1 | "Portal" stops meaning a red or a blue: in code texts and tests it becomes "gateway" or "machine"; in the specification and other documents "red", "blue", "gateway" or "machine" by sense. No behaviour changes | two Sonnet agents (code; documents) | `go build`, `go vet`, every package's tests; the main session reads the diff |
| L2 | `portalgun`: the new commands (rules L-1 to L-15), its tests and man page | Sonnet, own worktree | the package's tests |
| L3 | `portal-blue`: the new commands (L-20 to L-26), the two additions to the control socket, tests and man page | Sonnet, own worktree; Opus reads the control-socket change | the packages' tests, the fuzz tests touched |
| L4 | Integration: end-to-end tests, smoke and real-machine scripts, deployment files, README, SPEC §9 as Proposed text | Sonnet after L2 and L3 merge | `make check`, `make smoke`, `make units`, `make browsers` once |
| L5 | Code review of L2 to L4 against the rules; `make check-slow` | Opus; main session | findings fixed or deferred here |
| L6 | The real machines: the three programs replaced, the sheepdog portal still served, `status` and `check` clean | main session | by hand, with the owner |
| L7 | Part B (an unlisted portal carries its own account): planned and reviewed as a phase of its own | — | — |
| L8 | Part C (`ask` covers sockets, keys and unlisted portals): the same | — | — |

Left out of part A on purpose, to be taken up with B and C or phase D:
`show <portal>`; changing a portal in place; the words in the daemon's log
lines and alarms and in the texts visitors are sent.

Deferred from the review of part A (2026-11-15), none of them a fault in
what a command decides:

- `requests` prints eight digits of an identifier and, when two share
  them, says to give more without showing more.
- A usage error that has a message of its own prints the message alone,
  not the command's forms; `portal-blue` prints both.
- `<wildcard label>` in the admin's help is `<wildcard-label>` in blue's;
  `help` is listed in a group by one and in a footer by the other.
- `gateway upgrade` is shown as taking `--binary` or `--show`; both
  together are accepted, as before.
- Rules with no test of their own: that blue's refusals are unchanged
  (L-26), the default of `--max-body` (L-15), the `issuer-account` half
  of L-2.
- Texts kept on purpose: the unit and firewall files installed on the
  public host still say "red" (they are compared byte for byte with what
  is installed); wire reasons, JSON keys and file names that hold
  "portal" in the old sense; "door names" in the specification's prose
  of section 6.

### Phase M, step by step

Phase M is steps L7 and L8 of phase L taken together: parts B and C of
`docs/proposals/cli.md`. B: an unlisted portal carries its own account.
C: `portal-blue ask` covers sockets, key access and unlisted portals, and
the admin approves. The rules were drawn up by a design agent from the
code, read independently before any code was written, and kept as a
digest for the implementing agents; the specification's text is §6, "An
unlisted portal's own account, and asking for one".

Found by the reading before any code: one format number must serve both
parts, since each program reads the current format and the one before;
the order of upgrading is admin, gateway, machine, since the gateway and
the admin both read a machine's report; a push must never drop a machine
for its format; formats are a matter for each kind of payload, so that
the statement and the pushed file stay as they are.

| Step | What | Who |
|---|---|---|
| M0 | The rules, and their independent reading | Opus designs; Opus reads |
| M1 | `internal/grant`: both formats read, every new field and rule, today's bytes pinned | Opus |
| M2 | Part B: registry schema 9; blue and the gateway (ownership, formats); the admin (which format, `open --account`) | Sonnet; Opus; Opus |
| M3 | Part B together: two accounts under one wildcard end to end; a mixed-version smoke against the build before | Opus |
| M4 | Part B read as a hostile local account, and as a hostile gateway and an operator in mid-upgrade | Opus, twice |
| M5 | Part C, first layer: the request's rules and saved state; the control socket's messages; registry schema 10 | Sonnet, three in parallel |
| M6 | Part C, second layer: blue's `Ask` and the proof of the socket; the admin's `requests` and `approve`; the commands | Opus; Opus; Sonnet |
| M7 | Part C together: the whole flow end to end; a script for the real machines | Opus |
| M8 | Part C read as a hostile local account, and as a hostile gateway and a compromised machine, with a reading of the code | Opus, twice |
| M9 | The real machines | main session, with the owner |

Deferred from phase M, none of them a fault in what is decided:

- A key asked for with a life over the admin's limit is refused in
  general words: blue's answer does not tell that cause from a malformed
  payload.
- The check of a port at ask time takes the time from the system and not
  from blue's clock, as the serving path's dialer does.
- Whether blue should drop a cookie set for a whole wildcard (§6 says
  why it does not).
- The swap of a link between blue's look at a socket's file and its
  connection is closed by the kernel's setting, which blue now requires;
  asking the kernel for the accepted socket's own file would close it
  without the setting.
- Two tests failed once each under load and passed alone
  (`TestReportFollowsChanges`, `TestWildcardBackoffEndToEnd`); both are
  in the tracker.

### Phase N, step by step

Phase N builds `docs/proposals/cli-2.md` as the owner directed on
2026-11-16: one way to open a portal, by the admin ("make it a hard cut.
If we have to plan for a refactor of the codebase to clear out the
technical debt, then do it"); required arguments positional; a socket
named by its full path; ports kept and plainly unprotected between local
accounts; no accounts, no requests, no random names, no control socket
on the machine; keys and links made on the admin host and listed in the
grant, good for seven days after its signing, with a daily push; one
format, 3. The specification's text is §6, "One way to open a portal,
and no accounts", and the phase-N parts of §9. The rules were drawn up as
a digest for the implementing agents (`spike/phase-n-digest.md`, rules
N-1 to N-50, overridden by V-1 to V-21).

**Why.** Requests, accounts, the kernel questions and two formats side by
side had made the code large for what one operator needs; the owner
chose to clear the debt rather than keep it. Across 312 files the phase
deleted 41,159 lines and added 14,803 (`git diff --shortstat d0afc7e`,
at the end of N10).

**The check that proves it.** The end-to-end tests open socket and port
portals, make, use and revoke keys and links, and close portals, with
`portalgun` alone; a registry of schema 10 made by the phase-M build
upgrades with `upgrade-registry`, keeps its unlisted label and issuer
line byte for byte, and its machine takes the first format-3 grant
without ordering its wildcard certificate again; no program accepts a
removed command or flag; `make check-slow`, `make smoke` and `make
browsers` pass. A socket that serves is shown only on the real machines
(below).

Found by the three readings of the design before any code, all taken into
the digest:

- **The path race for the socket's owner.** Checking a path and then
  connecting to it would let the socket's own owner swap in a link and
  make blue connect, as blue, to another socket: blue walks the path by
  descriptors and connects through `/proc/self/fd`, so the kernel question
  about who accepted could go.
- **Spent links coming back.** A link used up must stay used up across
  restarts and a lost links file: blue keeps a record of spent uses by
  hash until the link's expiry, each link carries the serial that first
  listed it, and `links_from` refuses links older than a loss.
- **The sizes.** Sixteen keys and links on each of forty portals with
  payloads of 256 bytes would not fit a grant: a pool of 300 credentials
  for a machine, payloads of 128 bytes.
- **The rollout order.** The gateway serves nothing from its upgrade
  until a take-over push; the service's socket moves first.
- **No socket test on a one-account machine.** A socket owned by the
  test's own account is refused as blue's own, and no override is added:
  blue's own uid comes from `os.Geteuid()` alone; in-process tests pass
  another uid, end-to-end tests assert the refusal and use ports.

| Step | What | Who |
|---|---|---|
| N0 | The digest and its three independent readings | main session; Opus reads |
| N1 | Requests out | Sonnet |
| N2 | Random names, port blocks, `map`, `unmap` out | Sonnet |
| N3 | The kernel questions, held ports and the stray-socket alarm out | Sonnet |
| N4 | Sockets by path: the walk, connecting through the descriptor, the shared directory removed | Opus |
| N5 | Credentials in the grant: keys and links served from it, the record of spent uses, `links_from`; then `portalgun key` and `link`, the credential table, signing that prunes, sets `since` and measures; the tests moved to them | Opus (V-3: N5a and N5b as one step, N5c after it) |
| N6 | Accounts, generations and the control socket out | Sonnet |
| N7 | Format 3 alone (N7a), and the registry's schema 12 with `upgrade-registry` (N7b), in parallel | Opus, twice |
| N8 | The commands: positional `open`, short portal names, `list`, `status`, `check`, the daily push timer, the manual, the README and the real-machine scripts | Sonnet |
| N9 | Integration: end-to-end, browser and smoke tests on the final commands | main session |
| N10 | Three security reviews of the built code (a visitor, a hostile gateway, a local account) and a code review; each finding first a failing test | Opus reads; Sonnet and Opus fix |
| N11 | The real machines | main session, with the owner |

Found by the reviews of the built code, each first shown by a test that
failed, and fixed:

- **A spent link back after two file losses.** `links_from` lived only
  in the memory: losing the links file and later the memory brought a
  spent link back. Both files now carry it, the memory records how many
  uses the links file had counted, and a links file from an earlier
  moment is not trusted.
- **A WebSocket outliving the window.** What a session had open went on
  past `credentials_until`, and a key's request in flight past its key's
  end. Both are now cut at that moment, by a timer.
- **A confirmation racing a grant.** A session made while a grant that
  dropped its link was written survived until the next periodic pass.
  The grant is now put in force, with its endings, in one step under the
  lock confirmations take.
- **The unsafe recipe for giving blue a socket.** The guide put a group
  holding `portal-blue` on the service itself, which would have opened
  the service's files to it. The recipes now grant the socket and its
  directory's search bit and nothing else.
- **The installer claimed a removal it had not done** of the old mount;
  it now says which step is left.
- **A push blocked by one link after a clock set back.** A link expiring
  more than seven days after a signing made every push fail; it is now
  left out of that grant and named, and listed again within its window.

Deferred from phase N:

- The wildcard portal, which replaces random names: decided in outline,
  not built (§6 says what is open).
- `show <portal>`, and changing a portal in place.
- `blue.Overview()` is read only by tests.
- Four tests failed once each under load and passed alone, and the
  fuzzing engine stalled at times with no failing input (a fuzz test is
  now run once more when that happens); all are in the tracker.
- The real-machine scripts (`real.sh`, `real-links.sh`, `real-keys.sh`,
  `real-wild.sh`) are converted to the final commands and not yet run;
  the owner's `real.env` needs `WILD_ACCOUNT` renamed `SERVICE_ACCOUNT`.

### Phase O, step by step

Phase O builds `docs/proposals/auth.md` as the owner decided it on
2026-11-18: a portal is open or restricted; a restricted portal lists keys
and links; a key is any token of 32 to 512 visible bytes, carried as
`Authorization: Bearer`, which an application may issue and the admin
adds with `key add`, or portalgun generates with `key generate`. The
specification's text is §6, "Open or restricted, and keys as bearer
tokens", and the phase-O paragraph of §9; the review's rules are O-1 to
O-16 in the proposal. Tests carry `// Proves SPEC §6 ("Proposed for
phase O"): <the rule>.`

**Why.** A key in the path did not fit the first consumer, whose program
already sends its own bearer token, and the four access words had grown
special rules for a portal with both ways in. A header key lets the
application and blue check one token, removes the path rewriting and the
cross-site defences it needed, and leaves two states and a list. The
owner asked for a hard cut, "No legacy code or fallback code", and for
the installed machines to be set up again from nothing.

**The check that proves it.** End to end, by `portalgun` alone, on
loopback: a program sending `Authorization: Bearer <key>` reaches the
service through a restricted portal, and without it, or with a wrong or
ended key, gets the 401 with `WWW-Authenticate: Bearer` and the service
hears nothing; the application's own token, added with `key add`, reaches
the application unchanged in `Authorization`, with `X-Portalgun-Key`; a
generated key's header does not reach the service; a path that used to
carry a key is just a path (401 on a restricted portal, forwarded on an
open one); port 80 answers 403 to any request with `Authorization`; no
program accepts a removed word, command or flag (`key new`, `link new`,
`--key`, `--link`, `--public`, `--key-max-ttl`, `upgrade-registry`, the
access words), and a registry or state directory of another version is
refused unread. `make check-slow`, `make smoke`, `make units` and `make
browsers` pass.

| Step | What | Who | Gate |
|---|---|---|---|
| O0 | The proposal and its independent review | main session; Opus reads | done 2026-11-18 |
| O1 | Formats and stores. `internal/grant` (`grant.go`, `grant_validate.go`): two states, key entries without payload and with the generated mark, `MaxGrant` 512,000, 2,000 keys and 300 links not pooled, format 4 for grants, statements, reports and pushed files. `internal/key`: what a key is (32 to 512 bytes, 0x21 to 0x7E), its hash, the bearer parser of O-3, generation. `internal/tunnel`: largest message 720,000. `internal/registry` (`credential.go`, `name.go`, `registry.go`): states, credentials without payload, no longest key life, schema 13; `upgrade.go`, `upgrade_test.go`, `testdata/schema10.sql` and `internal/admin/upgradereg.go` deleted. Every caller of `grant.Mode` and `Key.Payload` fixed mechanically so that `make check` passes: `internal/link` (`link.go`, `state.go`), `internal/red/state.go`, `internal/push` and `internal/redcmd` tests, about 50 files in `internal/blue`, `internal/admin` and `internal/registry`. Each test it skips carries `t.Skip("phase O: waits for O2a")` or `t.Skip("phase O: waits for O2b")` and is listed in its status row; O2a and O2b remove every skip. The main session makes the `test/e2e` edits (`linkrules`, `skeleton`, `wildcard`, `wildnames`) (AGENTS rule 9). | Opus | `make check`; slice for each package; fuzz for grant and key |
| O2a | Blue and the gateway. `internal/blue`: the order on a restricted portal (`/.portalgun/` with `link.Judge`, then a valid token, then a session with `link.Judge`, then the 401) in `proxy.go`, `linkpath.go`, `creds.go`; the refusal with `WWW-Authenticate: Bearer`; forwarding by who made the key; WebSockets and `inflight.go` cuts; the route optional on any portal; `/.portalgun/` on every restricted portal. Deleted: `keypath.go`'s path-key code, `browserCrossSite`, `keyAnswerHeaders`, K-30's `Referrer-Policy` and `Referer` removal on key requests; then `key.Target` and `key.SecretLen` in `internal/key`. Blue's config format 2, read first at start and in every `portal-blue` command, with the one sentence and exit before any other file is opened, created or removed. Deleted older-file handling: `oldFiles` and `removeOldFiles`, `links.go`'s `case old`, `memory.go`'s `OldestFormat`. `internal/link`: the session records the portal's state (`Place`, O-16), links-file version 4. `internal/red`: `redirect.go` 403 for `Authorization`, and `TakesKey` removed (`service.go`, `state.go`); `heldOf` and `holdWhatIsLeft` are general and stay. | Opus | slice for `internal/blue`, `internal/link`, `internal/key`, `internal/red`; fuzz for the parser's callers |
| O2b | The admin, in parallel with O2a. `internal/admin`: `open --open\|--restricted` (`portals.go`, `usage.go`, `resolve.go`), `key add` with the reading of §6 (the `--file` descriptor rule; a terminal detected and echo turned off with `golang.org/x/sys/unix` termios, `TCGETS`/`TCSETS`, already a direct dependency, no `x/term`; a seam for tests, which cannot fake a terminal), `key generate` with the 90-day default and `--ttl never`, `link generate` (`credentials.go`), `sign.go` for the new entries and limits and the refusal over `MaxPushed`, `check.go`, `list` and `status` words, next-step lines. Deleted, exactly: `testdata/grant-live-shape-phase-m.golden` and `TestOldStoredReportIgnored` (`cut_test.go`). `push --take-over` and `gateway upgrade` stay. `man/portalgun.1`, `man/portal-blue.1`, `man/portal-red.8` from the specification. | Opus | slice for `internal/admin`; the man tests in `internal/admin`, `internal/bluecmd`, `internal/redcmd` (`man_test.go`) |
| O3 | Integration: `test/e2e`, `test/browsers`, `test/smoke` (`smoke.sh` and the real-machine scripts) on the new commands; `deploy/README.md`; the manual pages checked against the built behaviour, since O2b wrote `portal-blue.1` and `portal-red.8` while O2a built it; the specification's text moved from "not yet built" to "built". | Sonnet, with the main session | `make check`, `make smoke`, `make browsers` |
| O4 | Five readings: as a visitor on the internet; as a hostile gateway; as another local account (a port collecting headers, a forged `X-Portalgun-Key`); as a link visitor holding a revoked key; and of the code for leftovers of the path-key form and the old build (a grep-level audit that no removed word, flag, field, file handling or fallback remains). Each finding first a failing test. | Opus | each fix's failing test, then slice |
| O5 | The gates on the final tree. | main session | `make check-slow`, `make smoke`, `make units`, `make browsers` |
| O6 | The installed machines set up again from scratch, once, for phases N and O together (below). | main session, with the owner | `real.sh`, `real-links.sh`, `real-keys.sh` on the machines |

The tests each step adds or deletes:

- **O1** adds table rows for each state, each key bound (31, 32, 512, 513
  bytes; 0x20, 0x7F), the generated mark, the limits (2,000 keys on one
  portal; the 2,001st refused; 17 links refused), the bearer parser's
  rows of O-3 and a fuzz test for it, a row refusing each older format
  and schema, and the worst case measured: the largest grant under
  `MaxGrant` and a pushed file of such grants against `MaxPushed`;
  deletes the payload rows for keys, the four-word mode rows,
  `upgradereg_test.go`, `upgrade_test.go` and the schema-10 fixture.
- **O2a** adds, in `internal/blue`, a row for each step of the order and
  each of O-2 to O-8 (a program's POST with a wrong token gets 401, not
  403; token wins over session and leaves it untouched; malformed equals
  none; header passed or removed by who made the key;
  `WWW-Authenticate`; preflight refused; a WebSocket with a key cut at
  its end and counted in `MaxKeyRequests`; route binding a link's
  visitor), blue refusing a config of format 1 before touching any other
  file, and in `internal/red` the 403 for `Authorization` on any name.
  It rewrites or deletes `keypath_test.go`, `keyframe_test.go`,
  `keyheaders_test.go`, `keystate_test.go`, `nokeylog_test.go`,
  `credcut_test.go`, `creds_test.go`, `datapath_test.go`,
  `rules_test.go`, `trailers_test.go`, `serviceconn_test.go`,
  `otherpages_test.go`'s key cases and blue's `cut_test.go`; in
  `internal/red`, `redirect_key_test.go` and `format3_test.go`.
- **O2b** adds rows for `open`'s states and refusals (both flags a usage
  error), `key add` from each source through the seam and each refusal
  (a file group-readable, a symbolic link, a FIFO, a second line, a key
  twice), that no key byte reaches the registry, actions or output, the
  identifier alone on standard output, the 90-day default, `--ttl never`,
  the ten-year cap, `link generate`, the push refused over `MaxPushed`;
  and a row for each removed word or flag refused; deletes
  `TestOldStoredReportIgnored`, the phase-M golden file, and the tests of
  `key new`, `--payload` on keys and `--key-max-ttl`.
- **O3** converts `test/e2e/key_test.go` and the browser worlds to bearer
  keys and two states, adds the check above end to end, drops every
  path-key address from the scripts, and adds two browser tests: a
  sibling page's `fetch` with `Authorization` (its preflight refused) and
  a sibling's WebSocket carrying the session cookie (refused by
  `link.Judge`).
- **O4** adds a failing test for each finding.

**O6, what setting the machines up again means.** Nothing of the
installed build is read again, so the owner sees the whole cost. In this
order:

0. On the admin host, the old push and check timers stopped and
   disabled: if the signing key is kept, the old registry would
   otherwise go on pushing. Keeping the admin's signing key (the TPM) is
   recommended, for the owner to confirm at the time; the alternative is
   a new one.
1. Blue and red stopped; `/var/lib/portal-red` and blue's state directory
   moved aside (`gateway add` refuses a red state of another admin key,
   exit 13 in `internal/admin/host/common.sh`).
1a. On the private machine, before the new programs are installed, the
   operator removes by hand what the old installation left there, since
   the installer no longer does: the old shared sockets directory
   (`/run/portal-blue-sockets`), its mount unit and its `tmpfiles.d` line,
   the group `portal-blue-sock`, the test accounts, and the memberships of
   the group `portal-blue`.
2. The new binaries installed on all three hosts.
3. A new admin directory and registry; the old directory kept beside it.
   No command makes the directory: the first `portalgun` command creates
   it.
4. The gateway prepared again with `gateway add`.
5. The machine set up with `portal-blue setup`. **Recommended, for the
   owner to confirm at the time:** copy the old `keys/` directory (its
   four `.pem` files) into the new state directory before `setup`; blue
   reuses existing keys and the certificate authority returns the account
   a key already has, so the machine key and both accounts stay and the
   CAA record need not change. The alternative: new accounts, the CAA
   record naming the wildcard's issuer account changed by the owner, and
   a new wildcard certificate ordered. If the keys are copied:
   - the four files keep exactly the names `portal.pem`,
     `certificate.pem`, `account.pem` and `wildcard-account.pem`; a key
     under another name is ignored without a word and a new account is
     opened;
   - they are owned by `portal-blue`, with mode 0600, in directories of
     mode 0700 (a state directory that others can read is refused);
   - `portal-blue setup` must be given `--staging`, since the first
     account is a staging account, and `wildcard-issuer` must be given
     `--production`; with the wrong authority the key is registered as a
     new account, its address changes, and issuance then fails on the CAA
     record;
   - `setup` contacts the authority and gets the existing account back;
   - the certificate cache is not copied, so one production wildcard
     certificate is ordered again, and every retry counts against the
     authority's limits.
6. `machine add` with the pairing string.
7. The wildcard again (`machine wildcard`) and its issuer
   (`portal-blue wildcard-issuer`, `machine issuer-account`).
8. Every named portal opened again with `open` and verified with
   `verify`.
9. A new unlisted portal for the consumer, whose clients are given the
   new name.
10. The consumer's socket in a directory of its own, blue given access by
    a recipe in `deploy/README.md` (blue restarted for its group).
11. The consumer's own token added with `key add`.
12. The daily push timer and the check timer installed
    (`deploy/portalgun-push.timer`, `deploy/portalgun-check.timer`, or the
    user units under `deploy/user/`).

Every portal is down from step 1 until the first wildcard certificate is
issued; every key, link and session of the installed build ends.

**Settled with the owner before O2b (2026-11-18).** The three points the
main session first took as defaults were answered the same day. A
generated key lives 90 days by default: "90 days is fine". Taken with it,
and the owner may still change them: `--ttl never` makes a key with no
expiry, and a key from `key add` has none unless `--ttl` is given. `link
new` becomes `link generate` ("Yes"). There is no upgrade path, the
machines being set up again ("Don't worry about setting up the machines
from scratch. That is fine."), so `upgrade-registry` and every reading of
an older build's files go in O1 and O2a, and no step is left after O6.
Decided by the main session after the second reading, for the owner to
overrule: a link session's requests on a restricted portal still pass a
`Bearer` header the grant does not list (§6, "A key ends").

### Phase P, step by step

Phase P builds `docs/proposals/phase-p.md` ("proposal 4") as the owner
decided it on 2026-11-18: `release` and `set` (P-A, P-B), the wildcard
portal (P-C), and a machine that takes sockets only and whose unit
confines it (P-D). The proposal was read once independently before any
code (`spike/phase-p-review.md`), and the owner answered its eight open
questions the same day (its "Decided by the owner"). Tests carry `//
Proves SPEC §N ("Proposed for phase P"): <the rule>.`;
`docs/history/section-map.md` says where each now stands. Three stages,
each shippable:

1. **Stage (i): `release` and `set`, no format change.** Registry
   (`FreeFrom`, `Release`, `HeldBack`, `LastHolding`, `SetOptions`, the
   shared-destination rule excluding the name changed), blue's cut of a
   name's connections when its route changes, the admin's `release`,
   `list --held` and `set`. The security review of the stage (Opus)
   changed four things, each first shown by a failing test: the CAA check
   climbs to the relevant record set (RFC 8659); a holding's wait is
   classed by the authority its record named and its account together;
   every holding's window ends at the release, not at its own close, with
   48 hours added for a `notBefore` set after signing; and a release
   while the clock is before the name's last holding is refused.
2. **Stage (ii): one cut.** Grant format 5 (the `wildcard` entry, its
   `Lookup`, `authorities`, the sockets-only reason, the report's
   `served[].wildcard` and `network`), pairing format 2, registry schema
   14 (the wildcard portal, the machine's two choices, each holding's
   authority), blue's `config.json` format 3. Red routes names under a
   wildcard portal and counts the label as one name, and paces each
   machine's tunnels; the tunnel budgets stream windows; blue serves
   wildcard portals with their own certificates and the sibling `Host`
   rule, takes sockets only by default and reports `directory replaced`;
   the admin's `open --wildcard`, pasted lines from standard input, and
   the sockets-only refusal. Then the deploy units' non-network layer, the
   end-to-end, smoke and browser tests, and the whole-stage review
   (hostile gateway, hostile visitor, compromised machine).
3. **Stage (iii): the network.** The CONNECT relay on red's port 80, the
   gateway by address, `IPAddressDeny=any`, no bound port, and blue's
   start-up self-test (SPEC §5, §8, §10, §15). No format change.

**Spikes**, on a real machine with systemd 252. A socket directory
rebuilt by `RuntimeDirectory=` at a restart goes stale (empty, link count
0) inside a unit that bound it with `TemporaryFileSystem=/run:ro` and
`BindReadOnlyPaths=`; with `RuntimeDirectoryPreserve=yes`, or a directory
made once, the socket made again stays visible (S-B). Under that view
with `ProtectProc=invisible` and `ProcSubset=pid`,
`openat(O_PATH|O_NOFOLLOW)`, `fstat` and `connect` through
`/proc/self/fd/<n>` work
(S-3). `PrivateUsers=yes` maps other accounts to uid 65534: not used.
`SocketBindDeny=any` was silently not enforced: not relied on. The
certificate library's `fd/` listener passes at the pinned version (S-A,
first half, 2026-11-18). S-C, S-D and S-E wait for stage (iii).

**Found in stage (ii), and bounded:** a hostile machine sending
one-byte frames made red hold about 27 times its window budget on the
heap, and a visitor could make red do the same to blue. Each end now
limits a stream's unread frames and gathers small writes (P-C15a), and
counts in its budget what its streams hold beyond their windows, resetting
the streams that hold most past an eighth of the windows (P-C15b, built
2026-11-19 after the owner refused a larger `MemoryMax`): the budget is the bound,
144.25 MiB a machine and 576 MiB a gateway (SPEC §8, "Tiny frames", and
§11, "Unread frames").

## Part 4. Testing strategy

Checks run from cheapest to dearest and stop at the first failure.

| Gate | When | What | Budget |
|---|---|---|---|
| Inner | after each small edit | build, `go vet` and the tests of the one package touched | seconds |
| Slice | when a unit of behaviour is complete | that package's tests with the race detector, and 10 s of each fuzz test whose code changed | under a minute |
| Full, `make check` | before a step is called done, and before every commit | formatter check, `go vet`, `staticcheck`, all unit tests with the race detector (which replay every saved fuzz input), the multiplexer's hostile-peer tests, the end-to-end test. Needs no network | about three minutes |
| Slow, `make check-slow` | at the end of each step that adds a fuzz test, and of each phase | 30 s of every fuzz test at a step's end, 10 min at a phase's end; `govulncheck`, which needs the network; cases that need real time, such as a response that starts after 75 s; load tests from phase E | minutes to an hour, unattended |
| Browsers, `make browsers` | whenever blue's HTTP handling changes, and at the end of each phase | headless Chromium and Firefox against the loopback setup, driven by a Go test as the spikes drove them: WebSocket, connection reuse and 421, and from phase B a link's exchange, the sibling-name attacks, and a service worker that answers only GET | a few minutes |
| Smoke | from step 5 on loopback; on the real machines at step 9 and at the end of each phase | the commands an operator would run, then real browsers. On the real machines it also covers what no other gate can: the VPN-only route out, SSH and the locked account, the TPM, staging certificates under the real CAA records | by hand |

What keeps the full gate fast and trustworthy:

- **Our own rules read a clock the test supplies.** Expiry, serial
  numbers, the time floor, back-off and sessions never read the system
  clock directly. The test clock keeps wall time and elapsed time apart,
  so that "the clock was set back" can be tested.
- **Library timers cannot be faked, so they are made short.** The
  certificate library, the multiplexer, TLS and HTTP keep their own
  timers. In tests these are configured in milliseconds, and a test waits
  for a condition with a deadline, never for a fixed time. Renewal is
  tested by forcing it, as the certificate spike did.
- **Pure packages carry the rules.** What counts as a name, envelope
  verification and blue's acceptance of a grant are functions with no
  network or disk, tested by tables. Each refusal in the specification has
  a row.
- **The three programs run in one test process**, each started by the
  function its `main` calls, on loopback ports chosen by the system, with
  nothing held in package-level state: the certificate library's shared
  defaults are forbidden. The library still keeps some state for the
  whole process (challenges in progress, renewal jobs, retry delays), so
  two portals in one test process never serve the same name. Pebble is started once for the test run, with
  its random delays and random refusals turned off. One further case runs
  the built binaries, to prove the build.
- **The caller's account is the one thing a single test process cannot
  vary.** The control socket reads it through one small function, which
  the tests replace to play other accounts; the real reading from the
  kernel is checked by the smoke script in the test jail, under accounts
  made for it, as the spike did on the public test host.
- **No machine-specific dependency in `make check`.** The push travels
  through the same receiver code over a local pipe in place of SSH; DNS
  lookups go to a resolver the test supplies; signing uses a file key.
- **Fuzz tests keep their findings.** Seeds come from the reviews' hostile
  inputs and the bake-off; any input that ever failed is committed and
  replayed by the ordinary unit tests.
- **Each test names the rule it proves**, in a comment of fixed form giving
  the specification's section, so that a rule without a test can be listed
  mechanically. Each phase's review checks that list.
- **After publishing**, `make check` runs on every push in a hosted
  runner, and `make check-slow` nightly.

Fuzz tests and the step that adds each:

| Parses | Step or phase |
|---|---|
| Names | 1 |
| Envelopes; grants, statements, reports; the pushed file | 2 |
| The tunnel's control messages; the multiplexer's reader, ported from the bake-off | 3 |
| The locked account's command line | 5 |
| A link's token in an address; the control socket | B |
| DNS questions to red's responder | C |
| Red's event log, as the admin reads it | D |

## Part 5. Who does the work

The main session decides, briefs, checks and integrates. It does not write
the bulk of the code or read the bulk of the text. Sub-agents do, each on
the cheapest model that does the task reliably.

| Model | Used for | In this project |
|---|---|---|
| Small and fast (Haiku) | Finding things, inventories, pulling facts from documentation, triage of long output, fully specified mechanical edits | Drafting each step's table of cases from the specification; summarising spike code before it is ported; which library option does what; triage of a failing gate or fuzz log; listing rules without tests; formatter and lint fix-ups; the `Makefile` |
| Mid (Sonnet) | Implementation from a written contract, tests for existing behaviour, run-and-fix loops with a clear pass condition, first-pass review | The pure packages; the registry; command wiring; the push receiver; reports and `check`; the test harness and end-to-end cases; a first read of every diff against its contract |
| Strongest sub-agent (Opus) | Concurrency, security-sensitive code, unfamiliar library interfaces, hard debugging, independent review | The tunnel package; red's router and limits; blue's certificates; blue's request path; in phase B the control socket and the caller's account, the link exchange, sessions and the rule on other pages' requests; every phase's code review and security reviews |
| Main session | Design decisions, contracts, integration, the real machines | Package interfaces; every brief; verifying the case tables; the security-relevant files of every diff; `make check`; the TPM signer; anything touching the public host or the confined machine |

How the work is cut so that cheaper models succeed:

- **Contract first.** Before a package is delegated, the main session
  writes its exported types and function signatures with their doc
  comments. A small model drafts the table of cases its tests must cover
  from the specification, and the main session corrects it. The sub-agent
  fills in the bodies and the tests.
- **One package, one agent, one gate.** A brief names the files the agent
  may touch, the specification sections to read, the gate command that
  proves success, and the reply format. The agent runs the slice gate
  itself and reports its output.
- **Shared files belong to the main session**: `go.mod` and `go.sum`, the
  `Makefile`, `internal/testutil`, the `test/e2e` skeleton and the saved
  fuzz inputs. An agent that needs a change there asks for it.
- **Each agent works in its own copy of the repository** (a worktree), so
  parallel agents never write the same file. Up to three at a time, on
  packages that do not import each other.
- **Two readers before the main session.** A mid model reads each diff
  against its contract and reports departures. The main session then
  reads that report and, itself, every file where a mistake would be a
  security fault.
- **Security-sensitive code is written once by the strongest sub-agent**
  rather than written cheaply and repaired. Rules that are pure and fully
  tabulated (names, grant acceptance) are the exception: a mid model writes
  them against the table, and the phase's security review reads them.
- **Spike code is a reference, not a source.** A port starts from a small
  model's summary of what the spike proved and which of its shortcuts must
  not be carried over, such as the old multiplexer and its adapter.
- **A failed delegation** gets a better brief first, then the next model
  up. It is not re-run unchanged.
- **Reviews are independent.** A reviewer gets the code and the
  specification, not this plan and not the author's account. The security
  review is three reviewers, one for each attacker's position.

Phase A, step by step. Agents on one line run in parallel.

| Step | Main session | Sub-agents (model) |
|---|---|---|
| 1 | `go.mod`, `AGENTS.md`, contracts for `names` and `state`, `internal/testutil` | Case table for the name rules (Haiku); then `internal/names` (Sonnet), `internal/state` (Sonnet), `Makefile` and the Pebble launcher (Haiku, from the spikes' settings) |
| 2 | Contracts for `signed` and `grant`: every structure of §10 | Case table (Haiku); then envelopes and the file signer (Sonnet), the structures and the pushed file (Sonnet) |
| 3 | Contract for `tunnel` and the stream formats; integration; the first end-to-end run | Summary of the spikes' red and blue (Haiku); then the handshake and multiplexer session (Opus), red's router (Opus), blue's certificates and proxy (Opus) |
| 4 | Verifies the table of refusals | Table of every refusal in §4 (Haiku); then the acceptance rules, serial numbers and the time floor (Sonnet) |
| 5 | Command design; the registry's schema | Registry (Sonnet), commands and `portal-blue init` (Sonnet), the push receiver with its fuzz test (Sonnet); then the loopback smoke script (Sonnet) |
| 6 | Report contract; the list of `check` conditions | Reports and status (Sonnet), `check` and the lookups over HTTPS (Sonnet), blue's alarm and the notify command (Sonnet) |
| 7 | Verifies the list of cases | List of cases from §5, §10 and §11 (Haiku); then blue's request path and red's limits (Opus), the end-to-end and browser cases (Sonnet) |
| 8 | The renewal spike; which lifetimes to shorten | Reconnection, displacement and clean-up (Opus), renewal, expiry and re-signing cases (Sonnet) |
| 9 | Everything on the real machines; the TPM signer | Service units and the `red init` script (Sonnet); triage of logs (Haiku) |
| 10 | Verifies each finding before acting on it | Code review (Opus); three security reviews (Opus); rules without tests, listed (Haiku) |
| 11 | With the owner | |

Phase B, step by step.

| Step | Main session | Sub-agents (model) |
|---|---|---|
| B1 | The question for each spike; the jail | The browser spike (Sonnet) |
| B2 | Contracts for `internal/link` and the socket's messages; the pages' text; integration; the first end-to-end run | Case table for "Making a link" and "The exchange" (Haiku); then the socket's admission and the caller's account, with blue's exchange and session (Opus); `internal/link` against the table, and `name add --mode link` (Sonnet); the browser gate's two small drivers, from the spike (Sonnet) |
| B3 | Verifies the table; reads the state and socket code | The rest of `internal/link` and the fuzz tests (Sonnet); blue's store, saving, limits and the closing of a session's connections (Opus); `link list` and `revoke`, the report's counts, end-to-end cases (Sonnet) |
| B4 | The rule's table, row by row against SPEC §6 | The rule as a pure function against the table (Sonnet); its place in blue's request path, the cookie and header handling (Opus); the browser gate's sibling world and attacks (Sonnet) |
| B5 | The registry's change; reads blue's handling of a grant | The registry's generations and `link revoke --all` (Sonnet); blue ending links on a changed entry (Opus) |
| B6 | Command design; the request's path through the registry | `register` on blue, with the port's owner and the limits (Opus); `request list`, `approve`, `dismiss` and the display of a hostile request (Sonnet); end-to-end cases (Sonnet) |
| B7 | Reads both sections that sites rely on | The pages and the help text (Sonnet); every command against its page, listed (Haiku) |
| B8 | Everything on the real machines | The smoke script's new cases (Sonnet); triage of logs (Haiku) |
| B9 | Verifies each finding before acting on it | Code review (Opus); three security reviews (Opus); rules without tests, listed (Haiku) |
| B10 | With the owner | |

## Status

| Step | State |
|---|---|
| 0 Multiplexer bake-off | done |
| 1 Scaffold | done 2026-11-12. `make check` and `make check-slow` pass. The test clock was left for step 4, where the first rule that reads a clock is written |
| 2 Formats | done 2026-11-12. `make check` and `make check-slow` pass, with nine fuzz tests. The TPM signer comes at step 9; until then the admin signs with a key in a file |
| 3 Walking skeleton | done 2026-11-12. One request end to end against the test authority, on go-yamux; no fallback needed. The programs under `cmd/` come with their commands in step 5; blue reconnecting comes in step 8 |
| 4 Acceptance rules | done 2026-11-12. The rules, the time floor and blue's memory of what it accepted, with end-to-end cases for a lower serial, a future date, a clock set back and an expired grant. The admin's rule against signing with a clock gone back is written; the command that overrides it comes with the registry in step 5 |
| 5 Registry and commands | done 2026-11-12. The registry, the admin's commands with signing and the push, red's service and the locked account's command, `portal-blue init`, `run` and `names`, an end-to-end test driven by commands alone, and the smoke script on loopback (`make smoke`). What the commands had to settle is in SPEC §9, confirmed by the owner. Narrower than the specification until later steps: `name add` accepts `open` only (blue serves `link` from phase B) and an account only with its number; a removed name can be added again only to the portal that held it, since `check` and `certs`, which end the hold-back, come later; the SSH key and the recorded host key come with `red init` in step 9; `portal-blue run` ends when its tunnel does, until reconnecting arrives in step 8. For the reviews of step 10: the four points in SPEC §4, "The first commands" |
| 6 Reports and checking | done 2026-11-12. Blue's signed reports and its alarm; red's status record and the locked account's second word, `status`; the registry's memory of what it signed and saw; `portalgun status` and `check` with the notify command; the display rule for text from outside. The plan's cases (a withheld grant, an altered report, a replayed report, a stale portal, a grant never issued, a changed CAA record) each fail `check`, and the end-to-end test and the smoke script run `status` and `check` with the real programs. What the step had to settle is in SPEC §9, confirmed by the owner. Left for their own steps: the `certs` condition of `check` and the end of a name's hold-back; displacement, counted by red now and by blue from step 8. For the reviews of step 10: the points in SPEC §4, "Reports and `check`" |
| 7 Data path rules | done 2026-11-12. Blue's request rules (headers removed and set, WebSocket-only upgrades, the slow-body rule, the wait for a service, every limit by name); red's five connection limits, challenge handshakes counted apart, TCP keep-alive and the port 80 redirect; end-to-end cases with the real red and blue; the browser gate, `make browsers`, with headless Chromium and Firefox. What the step had to settle is in SPEC §11, confirmed by the owner. Moved: the browser case "connection reuse and 421" needs a wildcard certificate and runs with phase C. For the reviews of step 10 and the load spike of phase E: the points in SPEC §4, "The data path's rules" |
| 8 Life over time | done 2026-11-12. The renewal spike; blue reconnecting, displacement told and counted, connections closed for names no longer served; red's full-house rules (decided by the owner during the step); certificates over time (renewal at half-life, three first attempts at once, delays started again, the two-day rule); end-to-end cases with the real programs for weeks of re-signing, a lapse and recovery, red going away and coming back, displacement, a removed name, and a forced renewal on a 45-second certificate. What the step had to settle is in SPEC §5, confirmed by the owner; red's rules for what it accepts (SPEC §10) were decided at its end. For the reviews of step 10: the points in SPEC §4, "Life over time" |
| 9 Real machines | done 2026-11-12. Built: `red init` preparing a public host itself (with `--show`, and `--by-hand` for the printed instructions); the units and the firewall table; the TPM signer, tested against a software TPM, with `make test-tpm` for the real one; installers and units for `portal-blue` and for the admin host; a test service; the smoke script for real machines. Run on the real machines, on the staging service: the public host prepared and recorded, a portal paired on the confined machine, one static name served over the internet (SPEC §4, "The real machines"). The smoke script for real machines passes, and the TPM signer's test passed as root on the admin host's own TPM. Headless Chromium and Firefox both loaded the published name with the staging roots trusted. The owner opened the published name in a browser: the page showed the request as the service saw it, with the name as host and `https`, and its WebSocket answered. **Done 2026-11-12** |
| 10 Reviews | done 2026-11-12. An independent code review and three security reviews, from a hostile public host, from the web and local users, and from stolen keys and recovery; a pass listing rules without a named test. Every finding was reproduced by a test that failed before its fix, and fixed or recorded (SPEC §4, "The reviews of phase A"). The owner decided the guard for a restored registry (built), blue's new limits, and what is left for later: IPv6 sources to the load spike, key rotation to phase D with `reconcile`, a password on the TPM key to the real installation. `make check`, `make check-slow`, `make smoke` and `make browsers` pass on the result, and the pair on the real machines runs it. What the fixes changed in the rules is in SPEC §10, confirmed by the owner |
| 11 Acceptance on staging | done 2026-11-12. On the reviewed build, with the owner watching: the smoke script for real machines passed in full (the name served over the internet with the visitor's address and `https` beside it, a streamed answer, `status` and `check` clean, port 80 redirecting), and the owner's browser showed the page with its WebSocket answering. The zone holds the record that forbids all issuance and the name's own two records. **Phase A is complete.** The test name was taken down the same day at the owner's word; the public host and the jail's portal stay installed and connected with no names. The admin for them runs from the owner's account with no timers, so the grant lapses thirty days after the last push unless `portalgun push` is run |
| B1 Spikes | done 2026-11-12. The browser gate can press the confirmation page's button in both browsers with no library; under its unit's confinement blue can read a caller's account and a port's owner. Results in SPEC §6, "Before phase B is built" |
| B2 One link, end to end | done 2026-11-12. `name add --mode link`; the rules of a token, a link and a session in `internal/link`; the control socket open to blue's group, with the caller's account from the kernel and the account file's check; `portal-blue link new`; blue serving a `link` name with the confirmation page, the confirmation, the cookie, the three headers and the `401`. The end-to-end test makes, opens, confirms and uses a link by commands; the browser gate presses the real button in Chromium and Firefox and reads the cookie back. `make check`, `make smoke` and `make browsers` pass. What the step settled is in SPEC §6, "What the first link had to settle", proposed. Not safe to expose until B4: the rule on requests that other pages cause is not built |
| B3 A link's life | done 2026-11-12. Every option of `link new` with its limit; `link list` and `link revoke`; signing out; expiry and idleness; the limits on links and sessions; a restart; a change that cannot be saved; the `links` alarm. Ending a session closes the connections that carried it and cancels its answers in flight on every connection: the first build spared the connection that carried the sign-out, where a browser also holds its other tabs' streams, which a review of the diff found and tests now hold. End to end by the commands: a payload byte for byte, a two-use link, revocation with a WebSocket open. `make check`, `make check-slow` (39 fuzz tests), `make smoke` and `make browsers` pass. What the step settled is in SPEC §6, "A link's life", proposed |
| B4 Other pages, and what the service receives | done 2026-11-12. The rule on requests that other pages cause, as one pure function with a table of what browsers send and each attack, applied first on every request to a `link` name; blue's cookie cut from what the service receives; a service's `Set-Cookie` of blue's name and its `X-Portalgun-Answer` removed; the framing line added. The browser gate signs a visitor in and lets a hijacked sibling name try a `fetch`, a form, a WebSocket, a frame, its own link and a sign-out in Chromium and Firefox: none reaches the service, and the test fails with the rule switched off. A followed link, the name's own page and a service worker that answers only GET keep working. `make check`, `make check-slow` (41 fuzz tests), `make smoke` and `make browsers` pass. What the step settled is in SPEC §6, "Other pages, and a changed entry", proposed |
| B5 The admin ends links | done 2026-11-12. First the failing test: a `link` name removed and added again came back at generation 1. The registry now remembers the highest generation it ever gave each name (its file format goes to version 3); `portalgun link revoke --all` raises it and pushes. Blue ends a name's links and sessions when a grant arrives without the name or with another mode, account or generation, saving the endings before it accepts the grant and refusing the grant if it cannot. End to end: `link revoke --all` closes an open WebSocket and spends every link, and a new link works; a name removed and added again keeps none. The same gates pass |
| B6 Requests | done 2026-11-12. On the private machine: `portal-blue register` and `register --cancel`; the port's owner read from the kernel's tables of sockets, every row or none; the limits, the seven-day lapse, the request dropped once its name is granted; the request in blue's signed report. On the admin host: `portalgun request list`, `approve` and `dismiss`, judged by the rules of `name add` and approved by its very code (the registry's file format goes to version 4 for dismissals). End to end by the commands: a request filed, listed, approved, its records verified, the name served and a link made on it; refused for a port another account listens on, a port nobody listens on, a name already served, a second request for a name, and a bystander's withdrawal. `make check`, `make check-slow` (46 fuzz tests), `make smoke` and `make browsers` pass. What the step settled is in SPEC §6, "The admin's side of requests" and "Asking for a name, on the private machine", proposed |
| B7 Help text and manual pages | done 2026-11-12. `man/portalgun.1`, `man/portal-blue.1`, `man/portal-red.8`, of what the programs accept today; in `portal-blue`'s, what a service behind a `link` name may rely on, the advice for a site behind an `open` name, and how an account asks for a name. `make check` formats each page and fails on a warning; a test in each program's package fails if a command or option of its usage text is missing from its page, and one holds the exact header, cookie and path names a service relies on. The installers put the pages in place. No usage text needed changing. Where the specification and the programs were found to differ is listed for the owner |
| B8 The real machines | done 2026-11-13. The reviewed `portal-blue` and test service in the test jail; the public host left on phase A's build, since red's code did not change. `test/smoke/real-links.sh` passes on staging under three real accounts made for it: who reaches the socket; the bystander refused a name on the owner's port; an account made for the moment refused; the owner's request through the real public host, approved, verified and served; only the owner making, listing and revoking links; the exchange over the internet; revocation by the owner and by `portalgun link revoke --all`; an account's number given to another refused, with blue's alarm showing in `check`; and headless Chromium and Firefox following a link, pressing the button, and a sibling name's WebSocket, GET and frame not reaching the service. The record is in SPEC §6, "Links on the real machines". The script's first run failed where it confirmed a link within a second of opening it, which the rule from the reviews answers with the page again; the script now waits as a visitor would |
| B9 Reviews | done 2026-11-12. An independent code review and three security reviews, from the web, from the private machine, and from a hostile public host and a hostile portal. Found, each shown by a test that failed before its fix: a request smuggled to a service inside another's body, with one visitor receiving another's answer (blue now makes a connection to the service for each request); a double-click taking the visitor's press of the confirmation (a confirmation now counts only a second after its page was served); an older links file bringing ended links back (each link now records the entry it was made under); a restored registry signing a generation twice (a generation is now the time of the change); `request approve` acting on old or altered requests; `register` passing for another account's port (blue now judges by a connection it makes); one account holding the control socket; and smaller points. What a hostile public host and a sibling name can still do is stated in SPEC §6, "The reviews of phase B". The owner decided the reviews' open points and confirmed everything phase B settled (SPEC draft 12); the one decision that needed building, an open WebSocket counting as a session's activity, is built. `make check`, `make smoke` and `make browsers` pass on the result; `make check-slow` (46 fuzz tests) passed on the tree before that last change, which touched no parser. Found beside the phase and fixed as a change of its own: a phase A test of red, `TestSendDeadline`, failed under heavy load, because red asked the context, not the send, whether a send was cut off by its deadline, and so lost the log line that says why it closed a tunnel. The tunnel's send now says so itself; red's opening of a stream and blue's sending of a report had the same mistake. Sixteen runs of sixteen pass under the load that failed one in three. Still open: `TestSlowServiceFastClient` in blue failed once in an agent's run under heavy load and has not been reproduced |
| B10 Acceptance, and the first consumer | accepted 2026-11-13. On the reviewed build, with the owner: `real-links.sh` passed in full on staging (step B8), and the owner followed a link in their own browser, Safari, reached the test service with blue's three headers and the payload, and lost it when the link was revoked: "A link is needed". `make check`, `make check-slow` (47 fuzz tests), `make smoke` and `make browsers` pass on the build; the README says what works. **Phase B is complete.** Its first consumer was to be `sheepdogd` behind a `link` name; looking at it showed that a link does not fit a service that programs call, and the owner decided on 2026-11-13 that it goes behind a key and a door name instead (phases C and K). Left standing on staging: the names `demo` (link) and `hello` (open) with the test accounts and test service in the jail, until `real-links.sh --remove` is run; the public host on phase A's build. Not done: no build is tagged, as nothing is published yet |
| C0 Before anything is built | done 2026-11-13, but for port 53. The owner's decisions and the standing rules are in SPEC §8, with what an independent audit of the unbuilt parts found; a digest of every wildcard rule, 200 of them with line numbers, is what later briefs are given. `portalgun red upgrade` is built: a new `portal-red` on a prepared host, its hash checked on arrival, the host's SSH key the one recorded, keys, units and firewall untouched, the old binary put back if the new one does not answer, and a refusal if the units or rules this version needs differ. Run on the real public host: the service was down for at most 404 ms, red's state holds the tunnel key the registry records, the portal reconnected and both names answer. Found there for step C5: the host's own firewall denies incoming traffic by default and allows only 22, 80 and 443, so port 53 must be opened when the responder exists; only the local resolver holds port 53, on loopback, as the spike found |
| C1 Spike | done 2026-11-13, in `spike/c1` (untracked). (a) The test authority asks its one DNS server and follows no referral, so a delegation cannot be played; a stub that forwards a registered challenge name's question to that test's responder and relays the answer works, and holds no TXT record itself. (b) One portal, one cache and one account obtained a static name's certificate by its own challenge and a wildcard's by DNS, and each renewed by its own; with the certificate code as it stands, where one function always names the one configuration, the wildcard's renewal fails. The fix is to choose the configuration by the certificate's names. The DNS path opens no listener and leaves the held port alone. Found for C2: blue's certificate events drop a wildcard's name, since a name with `*` does not parse, so its attempts would not be counted and its place among first attempts never freed. (c) From the authority's published pages: in production five failed validations an hour for one name and account, then no new orders for it until one refills each twelve minutes; staging allows two hundred |
| C2 One wildcard, end to end | done 2026-11-13. The tunnel's three challenge messages; the responder's rule as a pure function; red holding at most four values for a wildcard, in memory, for ten minutes at most, and answering for them over UDP and TCP; the test authority's resolver forwarding a registered challenge name; blue's second certificate configuration, chosen by a certificate's names, with a wildcard's attempts counted and its place among first attempts freed, both of which failed on the code as it stood. End to end against the test authority: the wildcard's certificate obtained by DNS and a request through a fixed name; red answering nothing before it confirmed; a static name on the same portal still validated by its own challenge; nothing issued with the responder unreachable; a forced renewal of each going its own way. `make check`, `make smoke` and `make browsers` pass. The listener has no limits yet (C5) and nothing opens it in production |
| C3 Names under a wildcard, on blue | done 2026-11-14, but for one question to the owner. Fixed names of mode open or link under the wildcard's certificate with no new order; `portal-blue map` and `unmap`, for the wildcard's account only, over the control socket; mappings kept in blue's state; the pass over owners every fifteen seconds; `register` for a fixed name under the wildcard; the report carrying destinations and mappings. The review from the private machine found three faults (a pass that could be stretched to minutes, a flood of sockets that blinded blue, a restored mapping served before it was judged), each fixed from a failing test, and one open point: whether a listener on another address of a port should count against its owner (SPEC §8). The browser gate shows a second name reusing a connection in Chromium and retrying after 421, and seven attacks from a random name on a fixed `link` name refused; Firefox did not reuse a connection on loopback, so its retry is left to C8. Five tests that failed now and then under load were each reproduced and found to assert before the thing they checked had happened; one more, `TestSlowServiceFastClient`, was not reproduced in 28 runs under load and stays noted |
| C4 The admin's side | done 2026-11-14. `name add` for a wildcard with its account, `--random` and `--ports`, printing the three records; for a fixed name under it; `name verify` with a probe name that is never provisioned and a delegation that must be exactly the one name server; `name rm`; `check`; registry version 6. Not built: a warning in `request list` when a request's port is one another name leads to, carried to C9's list |
| C5 The responder against the internet | done 2026-11-14 on loopback. Limits by source in a bounded table, a truncated answer over the limit, limits on TCP, no answer larger than SPEC §8 allows; `--listen-dns` with no default; the unit and the firewall rule in host preparation. `red upgrade` now refuses a host prepared before the responder, so the real public host needs `red init` again, which replaces its tunnel key: asked of the owner before C8. `make check`, `make smoke`, `make units`, `make browsers` and `make check-slow` pass |
| C6 Life over time | done 2026-11-14. One fault found from a failing test: blue gave up a wildcard's order the moment its tunnel ended, where the specification has it send the value again; it now waits for the next tunnel within the same limit. End to end: each failed attempt is one value, one validation and one counted failure, with no more than one restart in fifteen minutes; a tunnel cut between the value's hand-over and the validation, red serving nothing meanwhile, and the same order succeeding; three failures raising the alarm for the wildcard once and `portalgun check` reporting it, both clearing when the responder is repaired. The alarm near a certificate's end is shown by unit tests only, since no certificate of the test authority lives the right length. `check` now names a wildcard's certificate `*.<name>`. `portalgun status` did not show what a portal serves and maps, against standing rule 4: it does now. One more test that failed now and then, `TestSubmitBadAnswer`, reproduced (2 in 1280 under load) and found to write its answer in place where the product renames |
| C7 Help and manual pages | done 2026-11-14. Most was written with the commands; added: a section on blue's alarms, the file that gives red its DNS address, `check` and `status` for a wildcard, each with a test of its page. All gates pass, the slow one with 53 fuzz tests. Found by the end-to-end test of `status`: a report's time is in whole seconds and the admin keeps a report only if its time is later than the one it holds. Blue never sends two reports less than ten seconds apart, so this drops nothing in use; the test had shortened that to a tenth of a second and failed 10 times in 12 runs under load until its reports were put more than a second apart |
| C8 The real machines | done 2026-11-14, but for two checks. The public host prepared again and red given its DNS address; a wildcard on the real zone verified and its certificate obtained from the staging authority through the delegation in eight seconds; `test/smoke/real-wild.sh` passes: a fixed name and a mapped random name served under the one certificate, an unmapped name, a name never provisioned and a deeper name closed, a bystander refused `map`, `status` showing the mapping. The real machines found three faults no loopback test could: red answered DNS only for a wildcard already granted, so none could be verified (the owner decided red answers the delegation of every challenge name whenever it has an address); verification wanted the resolver to vouch for an answer no signed zone holds; and the kernel shows a connection not yet accepted as root's, which refused one `map` in five and could have ended a mapping (30 of 30 accepted after the fix). The owner dropped the condition on listeners at other addresses. In real browsers through the internet, Chromium asked for the second name on the first name's connection, was answered 421 by inference from what the connections carried, and was answered as the second name on a new one; Firefox opened a connection of its own and never reused one, here as on loopback, so its retry after 421 is still not shown. Not done: a second certificate account refused under the CAA record, which red by design gives no way to try and the first spike showed on this zone; questions to the responder from outside, since neither the admin host nor the private machine may send DNS out |
| C9 Reviews | done 2026-11-14, but for one decision and what is deferred below. Four independent readings: the code; the internet at red's port 53; a hostile public host; an account on the private machine. Two faults were serious. From the internet, someone forging a validator's address could stop a certificate being issued (9 of 60 questions answered at 100 forged a second): TCP is now counted apart, UDP is never dropped silently, one budget bounds what red reflects, and the firewall leaves UDP 53 alone (60 of 60 at 1000 a second). On the private machine, any account could take a name's traffic while its service was down and dodge the pass every fifteen seconds: blue now asks the kernel whose process accepted each connection before it sends anything, the pass and every reading of the tables of sockets are gone (some 2,400 lines), and the design was read independently before it was built. On the real machines: with the old unit every owned name is refused and the alarm raised, with the new one served; a bystander holding a mapped port while its service was down accepted three connections and received no byte, visitors were answered 502, the alarm named the name, the mapping stayed, and the name was served again when its owner's service was back. The three scripts for the real machines pass. Open, for the owner: a portal with a full grant builds a report five times larger than a report may be, and so sends none. One end-to-end test (`TestWildcardBackoffEndToEnd`) once counted a second restart inside fifteen minutes and did not again in 46 runs |
| C10 Acceptance | the owner's browser, 2026-11-14 (Safari): the fixed name under the wildcard served, with its websocket; a mapped random name served; a name never provisioned refused with 421 "misdirected request", since the browser sent it on the connection it already held for a sibling name under the same certificate (a new connection is closed in the handshake, as the real-machine script shows). The owner confirmed the Proposed text of SPEC §8 for phase C. The slow gate passed on the final tree (53 fuzz tests, no vulnerability in code that is called), on its third run: the first two failed on tests under a heavily loaded machine, two of them test faults since fixed, two first certificates that came after their test's minute (deferred, below). The size of a full portal's report was settled the same day by a limit of 40 names (SPEC §8). |
| K0 Decisions and text | done 2026-11-14 but for the digest: the owner's four answers recorded above; the details in SPEC §6 as Proposed; the most names a portal holds built (40) |
| K1 Spikes | done 2026-11-14, on the private machine's kernel (6.1), from blue's unit as deployed with one group added: the kernel's table of Unix sockets, asked for one socket by its number, shows no peer before accept and then the accepter's number, whoever made the listener (made by root or by the owner and accepted by the owner: the owner's; made by the owner and accepted by another: the other's), about 20 µs a question; a socket in the directory of sockets is opened by blue and refused to a third account. No change to the unit's rules is needed; the directory and the group are made at installation |
| K2 Contracts | done 2026-11-14, lighter than planned: the two new modes and `HasLink`, `HasKey`, `Known`, `Protected`; a digest of 88 rules and an inventory of every place that compares a mode, both for briefs. The packages' own interfaces were set in the briefs of K3, and blue's and its command's are taken in order, not at once |
| K3 Four packages | done 2026-11-14, four agents at once: the grant's new fields and the report's (the most names a portal holds still 40 with them); `internal/key` (the secret, the store, the saved state, the request-target rule); the control socket's key messages and `portal-hello --socket` with an echo of the path it got; `internal/sockpath` (the rule on the socket's file, the directory and its group). Integrated and gated once; one fault at integration, a listed name with neither port nor socket (a random name not mapped) refused by the new answer's rule, fixed. A route's path may end in one slash |
| K4 The thin slice | done 2026-11-14 (Opus): a socket as a destination (the file's rule at every connection, then the kernel asked about both ends of blue's connection before a byte is sent), and the `key` way in on the request path, by the request-target as sent. The main session read the dial and the key's removal. Found by it: a link does not record its name's mode, so a change between `link` and `link,key` alone does not end links; no command makes that change in place today (deferred to `name set`, phase D) |
| K5 The rest of blue | done 2026-11-14 (Opus): keys kept in state as hashes and ended at start, at a grant and in the pass; a name with both ways in cleaned on a key's request (found: the slice passed blue's cookie on); 250 key requests at once for a name, every way out giving its place back; the report's key counts |
| K6 The admin | done 2026-11-14 (Sonnet): schema 7; `name add` with `--mode key`, `--socket`, `--route`, `--methods`, `--max-body`, `--key-max-ttl`, `--door`; `key revoke --all`; no grant signed while a protected name has no account; an open name refused on a protected name's destination (the link end-to-end test's open sibling given a listener of its own). Its manual page with it. The authority for the wildcard's certificate is not built yet: a design first |
| K7 Blue's commands | done 2026-11-14 (Sonnet): `key new`, `list`, `revoke`, `revoke --all`; `names` shows sockets and all modes and hides door names from other accounts; the manual page |
| K8 Red | done 2026-11-14 (Sonnet): port 80 answers 403 to a name that takes keys |
| K9 Integration | the end-to-end test by commands alone passes with the real kernel's answer (a door name, a key, a socket, each refusal, both revocations, port 80, another account's `names`); `make check` passes on the integrated tree. The smoke, units and browser gates pass on it, the browser worlds' link names given listeners of their own. Open: the browser case for a name with both ways in |
| K11 Real machines | done 2026-11-14, on staging certificates: red upgraded (down 366 ms); blue and the test service of this build in the jail; the group and the directory of sockets made by the script as the installer makes them; `real-keys.sh --prepare` and the run pass at the first try: a door name under the test wildcard served by key over a socket (the service saw the route's path, the query, the key's identifier and the payload, and no key), each refusal with the service hearing nothing (no key, a wrong key, another path, another method, 413, 411), another account refused `key new` and not shown the door, port 80 answering 403, another account's service on the same socket path given nothing (502) and the owner's served again, `key revoke` and the admin's `key revoke --all`. `real.sh` and `real-wild.sh` pass on this build. The admin's directory from before is kept beside it |
| K10 and K12 Reviews | three independent readings done 2026-11-14 (Opus), each asked for a failing test for what it could show. *An account on the private machine:* no way to another account's traffic, headers or keys; found that the directory of sockets let any account fill the machine's `/run` (now a small mount of its own, tried on the jail), that an account holding a million Unix sockets made the kernel's answer miss its limit and every socket name be refused (the question now has the connection's whole second, and its own alarm), and that a full disk keeps ended keys alive (deferred, in the tracker); blue now raises an alarm for files in the directory that are no granted name's socket. *A client on the internet:* nothing passes the key's check; found that requests without a key could hold every place of the portal's limit through answers blue itself writes, that a key's request carried method and path overrides past its route, that on a name with both ways in a key's answer could be framed in the session's origin, and that such a name told a live key from an ended one; all four being fixed from the reviewer's failing tests. *A hostile public host:* no fault; three low points deferred above. *The code:* no fault of the first rank; found the alarm for the directory blind to a fixed name's socket, a keys file that lapsed keys could make unreadable at the next start, and five faults in the scripts; all fixed, the two in the programs from tests that failed first. The rules without tests are listed above. The slow gate passes on the final tree (64 fuzz tests; no vulnerability in code that is called), at its second run: the first failed on the link end-to-end test, because one of the reading's lesser fixes refused a payload's edge spaces at the control socket with a worse reason than the stores give; that fix was taken back. `smoke`, `units` and `browsers` pass, and the three scripts pass on the real machines with the build before that one change was taken back |
| K13 Acceptance | accepted by the owner on 2026-11-14, on the real machines' results. Decided with it: a wildcard issued under an authority of its own holds door names only, the admin refusing any other name under it; and a full disk must not keep alive what a grant ended (item 9 of "Before phase B is built" changes: a grant takes effect in memory even when it cannot be saved). Open: the owner's confirmation of the Proposed text of SPEC §6; the wildcard's own authority being built; then the consumer's wildcard and its production certificate |
| K14 After acceptance | 2026-11-14. *The full disk:* a grant, and the handshake's statement, take effect in memory when they cannot be saved (the owner's change to item 9 of "Before phase B is built"); the alarm `memory unsaved`; the pass records them when it can; a grant file newer than blue's memory is taken up at start (Opus, from tests that failed first, each checked by breaking the code). *The wildcard's own authority:* the grant's field and the door-only rule, the line that carries the second account (Sonnet); `portal-blue wildcard-authority` and issuance under the account the grant names (Opus); the registry's schema 8, `blue wildcard-account`, the wildcard's CAA record and the admin's door-only refusals (Sonnet). The end-to-end test with two test authorities passes (the door's certificate from the second, the static name's from the first, a typed name under the wildcard refused). The slow gate (65 fuzz tests), `smoke`, `units` and `browsers` pass on the final tree; one run of `make check` before them failed once on `TestRunKeepsTryingWhenRedUnreachable` while a second suite ran on the machine, and it passed six times after (unexplained beyond load). The final build is on the real machines, the registry at schema 8, and `real-keys.sh`, `real.sh` and `real-wild.sh` pass. With the owner's word for each (2026-11-14): the account `sheepdog` made on the private machine (in blue's group); blue's second account opened at the production authority, the owner consenting to its subscriber agreement; the test wildcard and its names removed; the second account recorded by the admin; a new wildcard, its label chosen by the owner, added under `sheepdog` and pending its three records; a hand-off note written into the consumer's repository saying what its daemon must build (a Unix socket for HTTP, the key's identifier bound to its own tokens, running as its account). 2026-11-15: the owner's records in place, the wildcard verified at the first try, and the first production certificate obtained by blue seven seconds after the grant, by DNS-01 through red, under the second account: issued by the production authority for the wildcard alone, with the ordinary life of ninety days (the second authority's own profile). The static names keep their staging certificates; `check` finds nothing needing attention. Open: the door, once the consumer listens on its socket |
| L0 The surface as rules | done 2026-11-15. `docs/proposals/cli.md`, approved by the owner after one independent review (Opus), and the rules L-1 to L-27 drawn from it, read independently again before any code: the question before signing restored, the machine always named in `approve`, short names limited, the three additions to blue's control socket made optional fields so that a key just made is never lost against an older daemon |
| L1 The word "portal" | done 2026-11-15 (two Sonnet agents). In texts, comments and documents a red or a blue is no longer a portal: 145 source files and six documents, words only. Kept: JSON keys, wire reasons, file names |
| L2 and L3 The commands | done 2026-11-15 (two Sonnet agents in parallel). `portalgun`: `gateway`, `machine`, `open`, `close`, `list`, `verify`, `revoke`, `requests`, `approve`, `dismiss`, usage in groups, `help <command>`, next-step lines. `portal-blue`: `setup`, `wildcard-issuer`, `portals`, `ask`, `--control`, short portal names, the whole address from `key new`, the caller's own requests. Old words removed |
| L4 Integration | done 2026-11-15. End-to-end tests, browser tests, smoke and real-machine scripts, deployment files, README, man pages and SPEC §9 follow the new commands; recorded actions, findings and refusals use the new words. `make check`, `make smoke`, `make units` and `make browsers` pass on the merged tree |
| L5 Review | done 2026-11-15 (Opus). No security regression; nothing lost from the old commands. One fault fixed (an empty label in `--name` was accepted); the rest deferred above |
| L6 The real machines | done 2026-11-15. `make check-slow` passed first (65 fuzz tests). Then: the admin from the new build; the gateway upgraded with `gateway upgrade` (down under a second); the jail's blue replaced and its unit changed from `--socket` to `--control` in one restart (the build before kept beside it). After it: every portal served, the consumer's unlisted portal with its key intact, `check` clean, and `real.sh` and `real-links.sh` (with both browsers) passed with the new commands. `real-wild.sh` and `real-keys.sh` were converted and not run: no test wildcard remains on these machines |
| M0 to M4 Part B | done 2026-11-15. An unlisted portal has an account of its own (grant format 2, registry schema 9). The live shape of registry still signs, byte for byte, the grant the build before signed (pinned by a file made from the old code, and checked independently against the old admin). Read twice as an attacker: no way to another account's portal, keys or traffic; no downgrade, replay across formats or misreading by an older program. Faults found and fixed: the admin could be left unable to push after a gateway's host was replaced while a format-2 grant existed (it now asks the gateway what it reads); a refusal that told the operator to upgrade what was already upgraded. Accepted and written into §6: names under one wildcard share a parent name for cookies |
| M5 to M8 Part C | done 2026-11-16. `portal-blue ask` for a socket, key access and an unlisted portal; `portalgun requests` and `approve` with the route, the body limit and the longest key life shown; cancel by identifier; registry schema 10. The whole flow runs end to end on loopback with the real kernel's answer about who accepts (the accounts are played). Read twice as an attacker. Faults found and fixed: a socket's name could be taken from an account whose name extends another's (`www` asking for `www-data`); eight digits of an identifier could be made to name a different request than the one last listed, and a dismissed request could be approved by them; a route's path past 200 characters was cut in what the operator saw; a request could be approved again after its portal was closed; the swap of a link under blue's connection was closed only by a kernel setting blue did not check. Decided by the owner on the way: a socket asked for is named after the asking account |
| M9 The real machines | done 2026-11-16. Gates first, on the final tree: `make check-slow` (68 fuzz tests; it took four runs, three earlier ones each failing in a different place: two not reproduced and in the tracker, one a racy test of this phase, fixed), `make smoke`, `make units`, `make browsers` and the mixed-version smoke. Then, in the order admin, gateway, machine, with copies of the registry and of blue's state taken first: the registry migrated from schema 8 to 10; a push after each step accepted; the consumer's unlisted portal served throughout with its key intact, its grant in format 1 before and after. `real-ask.sh` passed in full with two throwaway accounts and the real kernel: an ask for a socket, the two refusals (a socket not named after the asker; a file that is the asker's but accepted by another account's process), `requests`, `approve`, the portal shown to its owner and hidden from the other account, a key whose address answered from the service, a second request withdrawn by its identifier. While its portal stood the live grant was format 2 and the consumer's key went on working. Found by the run: the script polled the admin faster than the public host's firewall admits new SSH connections (refused ones count too); it now waits twelve seconds between tries |
| N0 The digest | done 2026-11-16. `spike/phase-n-digest.md`, rules N-1 to N-50, read independently three times before any code (the path race for the socket's owner, spent links coming back, the sizes, the rollout order, no socket test on a one-account machine); every finding taken into it as V-1 to V-14 |
| N1 Requests out | done 2026-11-16 (Sonnet). `ask`, `requests`, `approve`, `dismiss`, their control requests, registry tables in use, end-to-end tests and smoke steps |
| N2 Random names out | done 2026-11-16 (Sonnet). The random entry, port blocks, `map`, `unmap`, `--random`, `--ports`, the report's mapped list |
| N3 Kernel questions out | done 2026-11-16 (Sonnet). Who listens and who accepted, held ports, the stray-socket alarm, `AF_NETLINK` and the netlink dependency |
| N4 Sockets by path | done 2026-11-16 (Opus). `grant.ValidSocketPath`; `internal/sockpath`, the walk with `O_PATH` and no-follow and the connection through `/proc/self/fd`, a table row for each word and the race test; the shared directory out of the installer, the unit and the manuals |
| N5 Credentials in the grant | done 2026-11-16 (Opus). Keys and links listed in the grant with `credentials_until`; blue serves them from it with its record of spent uses and `links_from`, and refuses links under an unsaved grant; `portalgun key` and `link new`, `list`, `revoke`, printed only once the gateway took the grant; the registry's credential table; signing that prunes, sets `since` and measures. `portal-blue key` and `link` removed |
| N6 Accounts and control out | done 2026-11-16 (Sonnet). Accounts, generations and the owner out of the grant, registry and admin; blue's control socket and `portal-blue portals` out; the unit without its runtime directory |
| N7 Format 3 and schema 12 | done 2026-11-16 (Opus, twice in parallel). Format 3 alone in every payload; the admin's format negotiation deleted; blue clears the old state files at the cut; red keeps an old pushed file unloaded until a take-over push. Registry schema 12, refused by every command but `upgrade-registry`, which a schema-10 fixture from the phase-M build proves |
| N8 The commands | done 2026-11-18 (Sonnet). `open <machine> <destination>`, short portal names, `list` and `status` in their final forms, `check`'s two findings, the daily push timer with user units, the recipe for a TCP-only service, the manuals, README and real-machine scripts; the formats columns dropped |
| N9 Integration | done 2026-11-18 (main session). End-to-end, browser and smoke tests on the final commands; two tests that raced fixed |
| N10 Reviews | done 2026-11-18. Three security reviews (Opus) and a code review of the built code. Fixed, each first shown by a failing test: a spent link back after two file losses; a WebSocket and a key's request outliving the window; a confirmation racing a grant; the unsafe recipe for giving blue a socket; the installer claiming a removal it had not done; a push blocked by one link after a clock set back. Deferred above |
| N11 The real machines | not done: waits for the owner and for the consumer's socket to move; now part of O6 |
| O0 The proposal and its review | done 2026-11-18. `docs/proposals/auth.md`, one independent review (rules O-1 to O-16), three rounds of the owner's answers; the specification's text in §6 and §9, proposed |
| O1 Formats and stores | done 2026-11-18 (Opus). Two states in the grant; a key is an identifier, a tagged hash, an optional expiry and a mark when portalgun generated it; registry schema 13 and format 4, each refusing any other; the bearer parser as one pure function, fuzzed; 2,000 keys and 300 links for a machine. The worst grant measures 456,345 bytes of 512,000. `upgrade-registry` deleted |
| O2a Blue and the gateway | done 2026-11-18 (Opus). The four-step order on a restricted portal; `Authorization` passed for an added key and removed for a generated one; the route optional on any portal; the gateway's port 80 answers 403 to a request carrying `Authorization`; the path-key code, the cross-site rule for keys, the sandbox headers and every handling of an older build's files deleted; blue refuses a state directory of another version before it touches anything, proved byte for byte |
| O2b The admin | done 2026-11-18 (Opus). `open [--open\|--restricted]`, `key add` (a prompt without echo, standard input, or `--file` under its rules), `key generate` (90 days unless `--ttl`), `link generate`; the key's plaintext is found nowhere but in its hash (the registry and its journal, the recorded actions, every output, the pushed file); the prompt tested on a real pseudo-terminal |
| O3 Integration | done 2026-11-18 (Sonnet; main session). The end-to-end, browser and smoke tests moved to bearer keys; two browser tests added (a sibling page's fetch with a bearer header fails at its preflight; a sibling WebSocket carrying a session cookie is refused); a duplicate key refused for its machine only; `status` shows each portal's state; the 401's log line gated |
| O4 Readings | done 2026-11-18 (Opus, twice, and a clean-up pass by Sonnet). As a visitor: no way to a restricted portal's service without a credential; found and fixed: `OPTIONS *` answered by the library outside blue's rules, and with it any HTTP/1.1 request that declared a body and never sent it holding its connection without limit after blue's own answer; an open portal's answers not cleaned of blue's cookie. As a gateway and of the admin: a key's plaintext escapes nowhere; found and fixed: "nothing was changed" false for a registry of another version (the version is now read read-only first); the prompt could be left without echo; a message that could be false after an unconfirmed push (the admin now pushes once more without the key). The hard cut: the word "door", the lists of formats in the pairing string, the hello and the push answer, fixtures of older builds, the installer's clearing of the old sockets directory and dead code removed. The reading as another local account was not run apart: what it would find on a port is the exposure the owner accepted |
| O5 Gates | done 2026-11-18, on the final tree: `make check-slow` (44 fuzz tests, none run twice), `make smoke`, `make units`, `make browsers` |
| O6 The machines set up again | done 2026-11-18, with the owner's word for each choice (the machine's keys copied into the new state directory; the admin's signing key kept; the daily push timer under the owner's account). The old admin directory, the gateway's state and the machine's state were moved aside and kept. The certificate authority returned both accounts the keys already had, so no DNS record changed; one production certificate for the wildcard was ordered again. On the new build: the named open portal and the restricted one verified and served; a new unlisted portal for the consumer, restricted, on a socket in a directory of the consumer's own, with a route; `check` clean; the push timer installed and run once. `real.sh`, `real-links.sh` (both browsers) and `real-keys.sh` passed: the last showed, with a real account and a socket in its own directory, a generated key arriving without `Authorization`, an added key arriving with it unchanged, every refusal, the gateway's port 80, a directory given to another account refused as `directory owner`, and both ways of ending a key. Found by the runs: the scripts ran admin commands faster than the public host admits new SSH connections; each now waits between them. Left for the owner and the consumer's session: the consumer's service restarted on its new socket, its own token added with `key add`, and then the old shared sockets directory, its mount unit and its group removed from the machine by hand. `real-wild.sh` was not run: the wildcard there holds unlisted portals only |
| P0 The proposal and its review | done 2026-11-18. `docs/proposals/phase-p.md`, one independent review (`spike/phase-p-review.md`), the owner's answers to its eight questions; three stages |
| P1 Stage (i): `release` and `set` | done and installed 2026-11-19. Registry, blue's cut on a changed route, the admin's `release`, `list --held`, `set`; the stage's security review (Opus) and its four changes to the release wait and the CAA check; SPEC §5, §8, §9 |
| P2 Stage (ii): the wildcard portal and sockets only | built 2026-11-19, merged on `stage2`: grant format 5, pairing format 2, registry schema 14, blue's config format 3; red's routing, limits and pace; the tunnel's window budget; blue's wildcard portals and sockets only; the admin's commands; SPEC brought to the code. Integrated 2026-11-19: blue's unit is the confined one (its non-network layer, `deploy/portal-blue.service`, with the drop-ins `sockets.conf` and `allow-ports.conf`; `install-blue.sh --socket-dir`), `portal-red.service` has `MemoryMax=1G` and `Restart=always`, red gives its tunnels one process-wide window budget, and the end-to-end, smoke and browser tests, the manuals and the real-machine scripts are on the final commands. The reviews are in progress. Tiny frames from a hostile machine (SPEC §8): the budget counts what streams hold, P-C15b, built 2026-11-19, for the owner's review |
| P3 Stage (iii): the network | built, integration done, review in progress (2026-11-20), merged on `stage3`, no format change: red's CONNECT relay on port 80 (signed by the machine key, the minute in the credential, the listed authorities only, public addresses only, its limits); blue binds no port (the unlinked challenge listener), reaches its authority only through the relay, dials the gateway by address (`run --dial`, required) and resolves nothing, and refuses to start where its unit does not confine the network (a UDP self-test: a denied TCP connect was measured to time out, not fail). Integrated: the unit's network layer (`IPAddressDeny=any`; `gateway.conf` from `install-blue.sh --gateway-address`, the unit failing closed without it; `allow-ports.conf` is `127.0.0.1`), the README's "What blue can reach", SPEC §4, §5, §7 to §11, §14, §15, `portal-red.8`. The admin's wording on the network is now the code's; the refusal of an unconfined host exits 3 and is not restarted. Left: the full gates, `real-confined.sh` on the admin host, and the review |
